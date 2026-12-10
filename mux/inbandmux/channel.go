package inbandmux

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/katzenpost/noiseshell_go/chanfsm"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// channel is one in-band channel. Its lifecycle is a chanfsm.State; all
// fields are guarded by m.mu, under which the machine is stepped and its
// effects executed (sending is appending to the channel's queue, which
// never blocks). cond is bound to m.mu and wakes readers and writers.
type channel struct {
	m      *Mux
	id     uint32 // our id: the peer puts it in frames to us
	peerID uint32 // the peer's id: we put it in frames to the peer
	typ    string
	cond   *sync.Cond
	st     chanfsm.State
	opened chan error // Open waits here; one slot, one OpenDone

	// Receive side.
	rbuf, ebuf bytes.Buffer
	recvWindow uint32 // bytes the peer may still send
	consumed   uint32 // read by the user, not yet credited back

	// Send side.
	sendWindow uint32
	peerWindow uint32 // the window the peer announced: credit never exceeds it

	// outq is the channel's queue of encoded frames awaiting a record, in
	// order; listed says it is on the mux's hot or bulk list.
	outq   [][]byte
	listed bool

	marks   mux.EchoMarks // echo_ack positions in the data read buffer
	queued  uint64        // data bytes queued to send: the next echo_ack's position
	reqs    chan *mux.Request
	waiters map[uint32]chan *frame.Reply
}

var _ mux.Channel = (*channel)(nil)

func (ch *channel) ID() uint32                    { return ch.id }
func (ch *channel) Type() string                  { return ch.typ }
func (ch *channel) Requests() <-chan *mux.Request { return ch.reqs }

// stepLocked applies e and executes the effects. payload is the frame to
// send if the machine sends one of its kind, or the frame that arrived.
// It returns a Reject's error, or a Violation's (wrapping mux.ErrProtocol)
// for the caller to fail the mux with.
func (ch *channel) stepLocked(e chanfsm.Event, payload frame.Frame) error {
	m := ch.m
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
			} else if r, ok := f.(*frame.Request); ok {
				r.ID = eff.ReqID
			}
			if err := m.enqueueChannelLocked(ch, f); err != nil {
				return err
			}
		case chanfsm.CloseWrite:
			// No native stream to half-close.
		case chanfsm.Release:
			if m.channels[ch.id] == ch {
				delete(m.channels, ch.id)
			}
		case chanfsm.OpenDone:
			ch.opened <- eff.Err // one slot, one OpenDone
		case chanfsm.Deliver:
			if err := ch.deliverLocked(payload); err != nil {
				return err
			}
		case chanfsm.Discard:
			// We said we read no more; the bytes count against the window
			// but go nowhere.
			switch f := payload.(type) {
			case *frame.Data:
				ch.creditLocked(uint32(len(f.Bytes)))
			case *frame.Stderr:
				ch.creditLocked(uint32(len(f.Bytes)))
			}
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
			return eff.Err
		case chanfsm.Violation:
			return fmt.Errorf("%w (channel %d)", eff.Err, ch.id)
		}
	}
	return nil
}

// controlFrame builds the frames the machine sends on its own.
func (ch *channel) controlFrame(k frame.Kind) frame.Frame {
	switch k {
	case frame.KindEOF:
		return &frame.EOF{Ch: ch.peerID}
	case frame.KindEOR:
		return &frame.EOR{Ch: ch.peerID}
	case frame.KindClose:
		return &frame.Close{Ch: ch.peerID}
	}
	panic(fmt.Sprintf("inbandmux: no payload for %v", k))
}

func (ch *channel) deliverLocked(payload frame.Frame) error {
	m := ch.m
	switch f := payload.(type) {
	case *frame.Data:
		ch.rbuf.Write(f.Bytes)
		ch.marks.Data(len(f.Bytes))
		ch.cond.Broadcast()
	case *frame.Stderr:
		ch.ebuf.Write(f.Bytes)
		ch.cond.Broadcast()
	case *frame.Credit:
		if uint64(ch.sendWindow)+uint64(f.N) > uint64(ch.peerWindow) {
			return fmt.Errorf("%w: credit overflow on channel %d", mux.ErrProtocol, ch.id)
		}
		ch.sendWindow += f.N
		ch.cond.Broadcast()
	case *frame.Request:
		id := f.ID
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.isClosed() {
				return m.closeErr
			}
			return ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalReply, ReqID: id}, &frame.Reply{Ch: ch.peerID, ID: id, OK: ok, Params: params})
		})
		select {
		case ch.reqs <- req:
		default:
			return ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalReply, ReqID: id}, &frame.Reply{Ch: ch.peerID, ID: id, OK: false})
		}
	case *frame.Reply:
		if w, ok := ch.waiters[f.ID]; ok {
			delete(ch.waiters, f.ID)
			w <- f // one slot
		}
	}
	return nil
}

// receiveLocked takes peer bytes after the window check.
func (ch *channel) receiveLocked(f frame.Frame, b []byte) error {
	if len(b) > int(ch.recvWindow) {
		return fmt.Errorf("%w: channel %d: %d bytes exceed window %d", mux.ErrProtocol, ch.id, len(b), ch.recvWindow)
	}
	ch.recvWindow -= uint32(len(b))
	return ch.stepLocked(chanfsm.Event{Kind: chanfsm.DataReceived, Frame: f.Kind()}, f)
}

// creditLocked accounts n consumed bytes and sends credit past the threshold.
func (ch *channel) creditLocked(n uint32) {
	ch.consumed += n
	if ch.consumed >= ch.m.window/mux.CreditThresholdDivisor && !ch.st.PeerClosed && !ch.st.LocalClosed {
		_ = ch.m.enqueueLocked(&frame.Credit{Ch: ch.peerID, N: ch.consumed})
		ch.recvWindow += ch.consumed
		ch.consumed = 0
	}
}

// read takes buffered bytes from buf; on the data buffer it honours the
// echo_ack markers (stopping at one not yet reported when marked) and
// returns the newest marker passed.
func (ch *channel) read(buf *bytes.Buffer, p []byte, marked bool) (int, uint64, error) {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	data := buf == &ch.rbuf
	for buf.Len() == 0 && !(marked && ch.marks.Ready()) {
		switch {
		case m.isClosed():
			return 0, 0, m.closeErr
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
	if data {
		ack = ch.marks.Consumed(n)
	}
	ch.creditLocked(uint32(n))
	return n, ack, nil
}

func (ch *channel) Read(p []byte) (int, error) {
	n, _, err := ch.read(&ch.rbuf, p, false)
	return n, err
}

// ReadEchoAck implements mux.Channel.
func (ch *channel) ReadEchoAck(p []byte) (int, uint64, error) { return ch.read(&ch.rbuf, p, true) }

// EchoAck implements mux.Channel: the marker joins the channel's queue
// behind the data written so far.
func (ch *channel) EchoAck(seq uint64) error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	if err := ch.st.Writable(); err != nil {
		return err
	}
	return m.enqueueChannelLocked(ch, &frame.EchoAck{Ch: ch.peerID, InputSeq: seq, Out: ch.queued})
}

func (ch *channel) write(k frame.Kind, p []byte) (int, error) {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	written := 0
	for len(p) > 0 {
		for ch.sendWindow == 0 && ch.st.Writable() == nil && !m.isClosed() {
			ch.cond.Wait()
		}
		if m.isClosed() {
			return written, m.closeErr
		}
		n := min(len(p), int(ch.sendWindow), m.maxData)
		b := append([]byte(nil), p[:n]...)
		var f frame.Frame = &frame.Data{Ch: ch.peerID, Bytes: b}
		if k == frame.KindStderr {
			f = &frame.Stderr{Ch: ch.peerID, Bytes: b}
		}
		if err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalData, Frame: k}, f); err != nil {
			return written, err
		}
		ch.sendWindow -= uint32(n)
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

// local steps a local event under the lock.
func (ch *channel) local(e chanfsm.Event) error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	return ch.stepLocked(e, nil)
}

// CloseWrite sends eof.
func (ch *channel) CloseWrite() error { return ch.local(chanfsm.Event{Kind: chanfsm.LocalEOF}) }

// CloseRead sends eor; buffered and later data is discarded.
func (ch *channel) CloseRead() error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalEOR}, nil)
	if !ch.st.Readable() {
		ch.rbuf.Reset()
		ch.marks.Reset()
		ch.ebuf.Reset()
	}
	return err
}

// Close sends close and ends both directions locally at once.
func (ch *channel) Close() error {
	if err := ch.local(chanfsm.Event{Kind: chanfsm.LocalClose}); err != nil && !ch.m.isClosed() {
		return err
	}
	return nil
}

// Request implements mux.Channel.
func (ch *channel) Request(ctx context.Context, kind string, params frame.Params) (bool, frame.Params, error) {
	m := ch.m
	w := make(chan *frame.Reply, 1)
	f := &frame.Request{Ch: ch.peerID, Kind_: kind, Params: params}
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return false, nil, m.closeErr
	}
	if err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalRequest}, f); err != nil {
		m.mu.Unlock()
		return false, nil, err
	}
	ch.waiters[f.ID] = w
	m.mu.Unlock()
	select {
	case r, ok := <-w:
		if !ok {
			if m.isClosed() {
				return false, nil, m.closeErr
			}
			return false, nil, mux.ErrClosed
		}
		return r.OK, r.Params, nil
	case <-ctx.Done():
		// The late reply is dropped by the machine rather than taken for
		// a reply to an unknown request, which would fail the connection.
		m.mu.Lock()
		delete(ch.waiters, f.ID)
		ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalCancelRequest, ReqID: f.ID}, nil)
		m.mu.Unlock()
		return false, nil, ctx.Err()
	}
}
