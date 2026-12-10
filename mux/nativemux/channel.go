package nativemux

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/katzenpost/noiseshell_go/chanfsm"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/transport"
)

// channel is one native channel: one transport stream with its own cipher
// states. Its lifecycle is a chanfsm.State stepped under mu; the effects
// that touch the stream go, in step order, to an outbox that a writer
// goroutine drains, so no lock is held across I/O and the wire order is
// the order of the steps. The stream is read by readLoop alone.
type channel struct {
	m   *Mux
	id  uint32
	typ string
	s   transport.Stream
	w   *recordWriter // the writer goroutine only (and tests)
	r   *recordReader // readLoop only

	mu      sync.Mutex
	cond    *sync.Cond // wakes Read and readLoop's flow-control wait
	st      chanfsm.State
	rbuf    bytes.Buffer
	ebuf    bytes.Buffer
	opened  chan error // Open waits here; one slot, one OpenDone
	reqs    chan *mux.Request
	waiters map[uint32]chan *frame.Reply
	marks   mux.EchoMarks // echo_ack positions in rbuf
	queued  uint64        // data bytes queued to send: the next echo_ack's position
	outbox  []outItem
	writing bool // a writer goroutine is draining the outbox
}

// outItem is one stream effect for the writer: a frame, a half-close or
// the release. done, if set, receives the send's result.
type outItem struct {
	kind chanfsm.EffectKind
	f    frame.Frame
	done chan error
}

var _ mux.Channel = (*channel)(nil)

func (ch *channel) ID() uint32                    { return ch.id }
func (ch *channel) Type() string                  { return ch.typ }
func (ch *channel) Requests() <-chan *mux.Request { return ch.reqs }

// step applies e under mu. payload is the frame to send if the machine
// says to send one of its kind (the application's data, request, reply,
// open or open_err) or the frame that arrived (for Deliver). done, if
// set, is handed the result of that send. It returns the error of a
// Reject and, separately, a Violation, which the caller passes to m.fail
// after unlocking.
func (ch *channel) stepLocked(e chanfsm.Event, payload frame.Frame, done chan error) (queued bool, rejected, violation error) {
	var effs []chanfsm.Effect
	ch.st, effs = ch.st.Step(e)
	for _, eff := range effs {
		switch eff.Kind {
		case chanfsm.SendFrame:
			// A local event's payload is the frame to send; a peer
			// event's is the one that arrived.
			f := payload
			if f == nil || f.Kind() != eff.Frame || !e.Kind.Local() {
				f = ch.controlFrame(eff.Frame)
				ch.enqueue(outItem{kind: eff.Kind, f: f})
				break
			}
			if r, ok := f.(*frame.Request); ok {
				r.ID = eff.ReqID
			}
			ch.enqueue(outItem{kind: eff.Kind, f: f, done: done})
			queued = done != nil
		case chanfsm.CloseWrite, chanfsm.Release:
			ch.enqueue(outItem{kind: eff.Kind})
		case chanfsm.OpenDone:
			ch.opened <- eff.Err // one slot, one OpenDone
		case chanfsm.Deliver:
			if err := ch.deliverLocked(eff, payload); err != nil {
				return queued, nil, err
			}
		case chanfsm.Discard:
		case chanfsm.Wake:
			ch.cond.Broadcast()
		case chanfsm.FailWaiters:
			for id, w := range ch.waiters {
				close(w)
				delete(ch.waiters, id)
			}
			close(ch.reqs)
			ch.cond.Broadcast()
		case chanfsm.Reject:
			return queued, eff.Err, nil
		case chanfsm.Violation:
			return queued, nil, fmt.Errorf("%w (channel %d)", eff.Err, ch.id)
		}
	}
	return queued, nil, nil
}

// step is stepLocked for callers outside the lock; a violation fails the
// mux.
func (ch *channel) step(e chanfsm.Event, payload frame.Frame, done chan error) error {
	ch.mu.Lock()
	_, rej, vio := ch.stepLocked(e, payload, done)
	ch.mu.Unlock()
	if vio != nil {
		ch.m.fail(vio)
		return vio
	}
	return rej
}

// controlFrame builds the frames the machine sends on its own.
func (ch *channel) controlFrame(k frame.Kind) frame.Frame {
	switch k {
	case frame.KindOpenOK:
		return &frame.OpenOK{Ch: ch.id, PeerCh: ch.id, Window: Window}
	case frame.KindEOF:
		return &frame.EOF{Ch: ch.id}
	case frame.KindEOR:
		return &frame.EOR{Ch: ch.id}
	case frame.KindClose:
		return &frame.Close{Ch: ch.id}
	}
	panic(fmt.Sprintf("nativemux: no payload for %v", k))
}

func (ch *channel) deliverLocked(eff chanfsm.Effect, payload frame.Frame) error {
	switch f := payload.(type) {
	case *frame.Data:
		ch.rbuf.Write(f.Bytes)
		ch.marks.Data(len(f.Bytes))
		ch.cond.Broadcast()
	case *frame.Stderr:
		ch.ebuf.Write(f.Bytes)
		ch.cond.Broadcast()
	case *frame.Request:
		id := f.ID
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			return ch.send(chanfsm.Event{Kind: chanfsm.LocalReply, ReqID: id}, &frame.Reply{Ch: ch.id, ID: id, OK: ok, Params: params})
		})
		select {
		case ch.reqs <- req:
		default:
			// Too many unanswered: refuse without waiting for the send.
			if _, _, vio := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalReply, ReqID: id}, &frame.Reply{Ch: ch.id, ID: id, OK: false}, nil); vio != nil {
				return vio
			}
		}
	case *frame.Reply:
		if w, ok := ch.waiters[f.ID]; ok {
			delete(ch.waiters, f.ID)
			w <- f // one slot
		}
	}
	return nil
}

// enqueue adds a stream effect to the outbox and makes sure a writer runs.
// The outbox is the channel's one ordered queue, so an echo_ack queued
// after data leaves after it; queued counts the data bytes in it so far.
func (ch *channel) enqueue(it outItem) {
	if d, ok := it.f.(*frame.Data); ok {
		ch.queued += uint64(len(d.Bytes))
	}
	ch.outbox = append(ch.outbox, it)
	if !ch.writing {
		ch.writing = true
		go ch.writer()
	}
}

// writer executes the outbox in order and exits when it is empty; the
// next enqueue starts another. After Release nothing more is queued.
func (ch *channel) writer() {
	for {
		ch.mu.Lock()
		if len(ch.outbox) == 0 {
			ch.writing = false
			ch.mu.Unlock()
			return
		}
		it := ch.outbox[0]
		ch.outbox[0] = outItem{}
		ch.outbox = ch.outbox[1:]
		ch.mu.Unlock()
		switch it.kind {
		case chanfsm.SendFrame:
			err := ch.w.send(it.f)
			if it.done != nil {
				it.done <- err
			}
		case chanfsm.CloseWrite:
			ch.s.CloseWrite()
		case chanfsm.Release:
			ch.m.dropChannel(ch)
			ch.s.Close()
			ch.w.reset()
		}
	}
}

// send steps a local event whose frame the caller waits to see written.
func (ch *channel) send(e chanfsm.Event, f frame.Frame) error {
	done := make(chan error, 1)
	ch.mu.Lock()
	queued, rej, vio := ch.stepLocked(e, f, done)
	ch.mu.Unlock()
	if vio != nil {
		ch.m.fail(vio)
		return vio
	}
	if rej != nil {
		return ch.localErr(rej)
	}
	if !queued {
		return nil
	}
	if err := <-done; err != nil {
		ch.mu.Lock()
		serr := ch.st.Writable()
		ch.mu.Unlock()
		if ch.m.isClosed() {
			return ch.m.closeErr
		}
		if serr != nil && e.Kind == chanfsm.LocalData {
			return serr
		}
		return err
	}
	return nil
}

// localErr prefers the mux's error once it has closed.
func (ch *channel) localErr(err error) error {
	if ch.m.isClosed() {
		return ch.m.closeErr
	}
	return err
}

// readLoop reads the stream's records and steps their frames, honouring
// the transport's flow control by pausing while the unread buffers are
// over ReadBufferLimit.
func (ch *channel) readLoop() {
	defer ch.r.cs.Reset()
	for {
		ch.mu.Lock()
		for ch.rbuf.Len()+ch.ebuf.Len() > ReadBufferLimit && ch.st.Readable() {
			ch.cond.Wait()
		}
		done := ch.st.Phase == chanfsm.Done
		ch.mu.Unlock()
		if done {
			return
		}
		frames, err := ch.r.next()
		if err != nil {
			ch.m.traceRecv(ch.id, nil)
			// The stream ended under us: a FIN or reset without the
			// peer's close before it, or our own release.
			ch.mu.Lock()
			if ch.st.Phase != chanfsm.Done && !ch.m.isClosed() {
				if _, _, vio := ch.stepLocked(chanfsm.Event{Kind: chanfsm.StreamClosed}, nil, nil); vio != nil {
					ch.mu.Unlock()
					ch.m.fail(vio)
					return
				}
			}
			ch.mu.Unlock()
			return
		}
		for _, f := range frames {
			ch.m.traceRecv(ch.id, f)
			e, ok := event(f)
			if !ok {
				ch.m.fail(fmt.Errorf("%w: unexpected frame %T on channel %d", mux.ErrProtocol, f, ch.id))
				return
			}
			if ea, isAck := f.(*frame.EchoAck); isAck {
				// Placed in the data stream for ReadEchoAck (phase 5b);
				// it has no part in the channel's lifecycle.
				var err error
				ch.mu.Lock()
				if ch.st.Readable() {
					err = ch.marks.Arrived(ea.Out, ea.InputSeq)
					ch.cond.Broadcast()
				}
				ch.mu.Unlock()
				if err != nil {
					ch.m.fail(fmt.Errorf("%w (channel %d)", err, ch.id))
					return
				}
				continue
			}
			if e.Kind == 0 {
				continue
			}
			ch.mu.Lock()
			_, _, vio := ch.stepLocked(e, f, nil)
			done := ch.st.Phase == chanfsm.Done
			ch.mu.Unlock()
			if vio != nil {
				ch.m.fail(vio)
				return
			}
			if done {
				return
			}
		}
	}
}

// event normalizes a received frame; a zero Kind means ignore it.
func event(f frame.Frame) (chanfsm.Event, bool) {
	switch f := f.(type) {
	case *frame.OpenOK:
		return chanfsm.Event{Kind: chanfsm.OpenOKReceived}, true
	case *frame.OpenErr:
		return chanfsm.Event{Kind: chanfsm.OpenErrReceived, Err: &mux.OpenError{Code: f.Code, Msg: f.Msg}}, true
	case *frame.Data:
		return chanfsm.Event{Kind: chanfsm.DataReceived, Frame: frame.KindData}, true
	case *frame.Stderr:
		return chanfsm.Event{Kind: chanfsm.DataReceived, Frame: frame.KindStderr}, true
	case *frame.EOF:
		return chanfsm.Event{Kind: chanfsm.EOFReceived}, true
	case *frame.EOR:
		return chanfsm.Event{Kind: chanfsm.EORReceived}, true
	case *frame.Close:
		return chanfsm.Event{Kind: chanfsm.CloseReceived}, true
	case *frame.Request:
		return chanfsm.Event{Kind: chanfsm.RequestReceived, ReqID: f.ID}, true
	case *frame.Reply:
		return chanfsm.Event{Kind: chanfsm.ReplyReceived, ReqID: f.ID}, true
	case *frame.EchoAck:
		return chanfsm.Event{}, true // phase 5
	}
	// Rekey is only valid as a record's last frame, where recordReader
	// consumed it; open is only valid as a stream's first record.
	return chanfsm.Event{}, false
}

// read takes buffered bytes from buf; on the data buffer it honours the
// echo_ack markers (stopping at one not yet reported when marked) and
// returns the newest marker passed.
func (ch *channel) read(buf *bytes.Buffer, p []byte, marked bool) (int, uint64, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	for buf.Len() == 0 && !(marked && ch.marks.Ready()) {
		switch {
		case ch.m.isClosed():
			return 0, 0, ch.m.closeErr
		case !ch.st.Readable():
			return 0, 0, io.EOF
		}
		ch.cond.Wait()
	}
	if marked {
		p = p[:ch.marks.Limit(len(p))]
	}
	n, _ := buf.Read(p)
	var ack uint64
	if buf == &ch.rbuf {
		ack = ch.marks.Consumed(n)
	}
	ch.cond.Broadcast()
	return n, ack, nil
}

func (ch *channel) Read(p []byte) (int, error) {
	n, _, err := ch.read(&ch.rbuf, p, false)
	return n, err
}

// ReadEchoAck implements mux.Channel.
func (ch *channel) ReadEchoAck(p []byte) (int, uint64, error) { return ch.read(&ch.rbuf, p, true) }

// EchoAck implements mux.Channel: the marker goes to the outbox behind
// the data written so far.
func (ch *channel) EchoAck(seq uint64) error {
	if ch.m.isClosed() {
		return ch.m.closeErr
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if err := ch.st.Writable(); err != nil {
		return err
	}
	ch.enqueue(outItem{kind: chanfsm.SendFrame, f: &frame.EchoAck{Ch: ch.id, InputSeq: seq, Out: ch.queued}})
	return nil
}

func (ch *channel) write(k frame.Kind, p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), frame.MaxPayload)
		var f frame.Frame
		if k == frame.KindData {
			f = &frame.Data{Ch: ch.id, Bytes: p[:n]}
		} else {
			f = &frame.Stderr{Ch: ch.id, Bytes: p[:n]}
		}
		if err := ch.send(chanfsm.Event{Kind: chanfsm.LocalData, Frame: k}, f); err != nil {
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

func (ch *channel) Write(p []byte) (int, error) { return ch.write(frame.KindData, p) }

// stderr is the extended-data view of a channel.
type stderr struct{ ch *channel }

func (s stderr) Read(p []byte) (int, error) {
	n, _, err := s.ch.read(&s.ch.ebuf, p, false)
	return n, err
}

func (s stderr) Write(p []byte) (int, error) { return s.ch.write(frame.KindStderr, p) }

func (ch *channel) Stderr() io.ReadWriter { return stderr{ch} }

// CloseWrite sends eof.
func (ch *channel) CloseWrite() error {
	if ch.m.isClosed() {
		return ch.m.closeErr
	}
	return ch.step(chanfsm.Event{Kind: chanfsm.LocalEOF}, nil, nil)
}

// CloseRead sends eor; buffered and later data is discarded.
func (ch *channel) CloseRead() error {
	if ch.m.isClosed() {
		return ch.m.closeErr
	}
	ch.mu.Lock()
	_, rej, vio := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalEOR}, nil, nil)
	if !ch.st.Readable() {
		ch.rbuf.Reset()
		ch.marks.Reset()
		ch.ebuf.Reset()
	}
	ch.mu.Unlock()
	if vio != nil {
		return vio
	}
	return rej
}

// Close sends close and half-closes the stream; both directions end
// locally at once. The stream is released when the peer's close arrives.
func (ch *channel) Close() error {
	ch.step(chanfsm.Event{Kind: chanfsm.LocalClose}, nil, nil)
	return nil
}

// Request implements mux.Channel.
func (ch *channel) Request(ctx context.Context, kind string, params frame.Params) (bool, frame.Params, error) {
	if ch.m.isClosed() {
		return false, nil, ch.m.closeErr
	}
	done := make(chan error, 1)
	w := make(chan *frame.Reply, 1)
	f := &frame.Request{Ch: ch.id, Kind_: kind, Params: params}
	ch.mu.Lock()
	queued, rej, vio := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalRequest}, f, done)
	if queued {
		ch.waiters[f.ID] = w
	}
	ch.mu.Unlock()
	if vio != nil {
		return false, nil, vio
	}
	if rej != nil {
		return false, nil, ch.localErr(rej)
	}
	if !queued {
		return false, nil, ch.localErr(mux.ErrClosed)
	}
	if err := <-done; err != nil {
		ch.cancelRequest(f.ID)
		return false, nil, ch.localErr(err)
	}
	select {
	case r, ok := <-w:
		if !ok {
			return false, nil, ch.localErr(mux.ErrClosed)
		}
		return r.OK, r.Params, nil
	case <-ctx.Done():
		ch.cancelRequest(f.ID)
		return false, nil, ctx.Err()
	}
}

// cancelRequest gives up on our request id; its late reply is dropped.
func (ch *channel) cancelRequest(id uint32) {
	ch.mu.Lock()
	delete(ch.waiters, id)
	_, _, _ = ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalCancelRequest, ReqID: id}, nil, nil)
	ch.mu.Unlock()
}
