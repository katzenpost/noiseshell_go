package nativemux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/transport"
)

// channel is one native channel: one transport stream with its own cipher
// states. mu guards the state below; cond wakes readers and the stream
// reader waiting for buffer room.
type channel struct {
	m    *Mux
	id   uint32
	typ  string
	s    transport.Stream
	w    *recordWriter
	r    *recordReader // readLoop only
	cond *sync.Cond

	mu         sync.Mutex
	rbuf, ebuf bytes.Buffer
	opened     chan error // Open waits here; nil for accepted channels
	isOpen     bool
	peerEOF    bool
	localEOF   bool
	peerEOR    bool
	localEOR   bool
	peerClosed bool
	// localClosed is set by Close and by an abandoned Open.
	localClosed bool
	failed      bool

	reqs    chan *mux.Request
	nextReq uint32
	waiters map[uint32]chan *frame.Reply
}

var _ mux.Channel = (*channel)(nil)

func (ch *channel) ID() uint32                    { return ch.id }
func (ch *channel) Type() string                  { return ch.typ }
func (ch *channel) Requests() <-chan *mux.Request { return ch.reqs }

// failLocked ends the channel: every waiter wakes and sees an error.
func (ch *channel) failLocked() {
	if ch.failed {
		return
	}
	ch.failed = true
	for id, w := range ch.waiters {
		close(w)
		delete(ch.waiters, id)
	}
	close(ch.reqs)
	if ch.opened != nil && !ch.isOpen {
		select {
		case ch.opened <- mux.ErrClosed:
		default:
		}
	}
	ch.cond.Broadcast()
}

// readLoop reads the stream's records and applies their frames, honouring
// the transport's flow control by pausing while the unread buffers are
// over ReadBufferLimit.
func (ch *channel) readLoop() {
	defer ch.r.cs.Reset()
	for {
		ch.mu.Lock()
		for ch.rbuf.Len()+ch.ebuf.Len() > ReadBufferLimit && !ch.failed && !ch.localEOR {
			ch.cond.Wait()
		}
		ch.mu.Unlock()
		frames, err := ch.r.next()
		if err != nil {
			ch.streamEnded(err)
			return
		}
		for _, f := range frames {
			done, err := ch.dispatch(f)
			if err != nil {
				ch.m.fail(err)
				return
			}
			if done {
				return
			}
		}
	}
}

// streamEnded handles the end of the stream: a FIN after the peer's close
// (or instead of it) is normal; anything else while the channel is live is
// the peer's close too, since the data path is gone.
func (ch *channel) streamEnded(err error) {
	ch.mu.Lock()
	wasOpening := ch.opened != nil && !ch.isOpen
	ch.peerClosed = true
	if !ch.localClosed {
		ch.localClosed = true
		ch.mu.Unlock()
		ch.w.send(&frame.Close{Ch: ch.id})
		ch.s.CloseWrite()
		ch.mu.Lock()
	}
	ch.failLocked()
	ch.mu.Unlock()
	ch.finish()
	if !errors.Is(err, io.EOF) && !ch.m.isClosed() && wasOpening {
		// The peer hung up on our open without answering: that is an
		// open_err for the opener.
		return
	}
}

// finish drops the channel once both sides have closed.
func (ch *channel) finish() {
	ch.m.dropChannel(ch)
	ch.s.Close()
	ch.w.reset()
}

// dispatch applies one received frame; done reports that the channel is
// finished and the loop should exit.
func (ch *channel) dispatch(f frame.Frame) (done bool, err error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	switch f := f.(type) {
	case *frame.OpenOK:
		if ch.opened == nil || ch.isOpen {
			return false, fmt.Errorf("%w: open_ok on channel %d not being opened", mux.ErrProtocol, ch.id)
		}
		ch.isOpen = true
		if ch.localClosed {
			// Open was abandoned; tell the peer and wait for its close.
			ch.mu.Unlock()
			err := ch.w.send(&frame.Close{Ch: ch.id})
			ch.s.CloseWrite()
			ch.mu.Lock()
			return false, err
		}
		ch.opened <- nil
	case *frame.OpenErr:
		if ch.opened == nil || ch.isOpen {
			return false, fmt.Errorf("%w: open_err on channel %d not being opened", mux.ErrProtocol, ch.id)
		}
		ch.isOpen = true // no further open_* expected
		ch.failed = true
		if !ch.localClosed {
			ch.opened <- &mux.OpenError{Code: f.Code, Msg: f.Msg}
		}
		ch.mu.Unlock()
		ch.finish()
		ch.mu.Lock()
		return true, nil
	case *frame.Data:
		if !ch.localEOR && !ch.failed {
			ch.rbuf.Write(f.Bytes)
			ch.cond.Broadcast()
		}
	case *frame.Stderr:
		if !ch.localEOR && !ch.failed {
			ch.ebuf.Write(f.Bytes)
			ch.cond.Broadcast()
		}
	case *frame.EOF:
		ch.peerEOF = true
		ch.cond.Broadcast()
	case *frame.EOR:
		ch.peerEOR = true
		ch.cond.Broadcast()
	case *frame.Close:
		ch.peerClosed = true
		if !ch.localClosed {
			ch.localClosed = true
			ch.mu.Unlock()
			ch.w.send(&frame.Close{Ch: ch.id})
			ch.s.CloseWrite()
			ch.mu.Lock()
		}
		ch.failLocked()
		ch.mu.Unlock()
		ch.finish()
		ch.mu.Lock()
		return true, nil
	case *frame.Request:
		if ch.localClosed {
			// Nothing follows our close on this channel; the request
			// dies with it.
			return false, nil
		}
		id := f.ID
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			return ch.w.send(&frame.Reply{Ch: ch.id, ID: id, OK: ok, Params: params})
		})
		select {
		case ch.reqs <- req:
		default:
			ch.mu.Unlock()
			err := ch.w.send(&frame.Reply{Ch: ch.id, ID: id, OK: false})
			ch.mu.Lock()
			return false, err
		}
	case *frame.Reply:
		w, ok := ch.waiters[f.ID]
		if !ok && ch.localClosed {
			return false, nil // a late reply to a request we gave up on
		}
		if !ok {
			return false, fmt.Errorf("%w: reply to unknown request %d on channel %d", mux.ErrProtocol, f.ID, ch.id)
		}
		delete(ch.waiters, f.ID)
		w <- f
	case *frame.Rekey:
		// Only valid as the last frame of a record, where recordReader
		// consumed it.
		return false, fmt.Errorf("%w: rekey not at the end of a record", mux.ErrProtocol)
	case *frame.EchoAck:
		// Phase 5.
	default:
		return false, fmt.Errorf("%w: unexpected frame %T on channel %d", mux.ErrProtocol, f, ch.id)
	}
	return false, nil
}

func (ch *channel) read(buf *bytes.Buffer, p []byte) (int, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	for buf.Len() == 0 {
		switch {
		case ch.m.isClosed():
			return 0, ch.m.closeErr
		case ch.peerEOF || ch.peerClosed || ch.localEOR || ch.failed:
			return 0, io.EOF
		}
		ch.cond.Wait()
	}
	n, _ := buf.Read(p)
	ch.cond.Broadcast()
	return n, nil
}

func (ch *channel) Read(p []byte) (int, error) { return ch.read(&ch.rbuf, p) }

// writeState reports why a write cannot proceed, or nil.
func (ch *channel) writeState() error {
	switch {
	case ch.m.isClosed():
		return ch.m.closeErr
	case ch.failed || ch.localEOF || ch.localClosed:
		return mux.ErrClosed
	case ch.peerEOR:
		return mux.ErrPeerStoppedReading
	}
	return nil
}

func (ch *channel) write(mk func([]byte) frame.Frame, p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		ch.mu.Lock()
		err := ch.writeState()
		ch.mu.Unlock()
		if err != nil {
			return written, err
		}
		n := len(p)
		if n > frame.MaxPayload {
			n = frame.MaxPayload
		}
		if err := ch.w.send(mk(p[:n])); err != nil {
			ch.mu.Lock()
			serr := ch.writeState()
			ch.mu.Unlock()
			if serr != nil {
				return written, serr
			}
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

func (ch *channel) Write(p []byte) (int, error) {
	return ch.write(func(b []byte) frame.Frame { return &frame.Data{Ch: ch.id, Bytes: b} }, p)
}

// stderr is the extended-data view of a channel.
type stderr struct{ ch *channel }

func (s stderr) Read(p []byte) (int, error) { return s.ch.read(&s.ch.ebuf, p) }
func (s stderr) Write(p []byte) (int, error) {
	return s.ch.write(func(b []byte) frame.Frame { return &frame.Stderr{Ch: s.ch.id, Bytes: b} }, p)
}

func (ch *channel) Stderr() io.ReadWriter { return stderr{ch} }

// CloseWrite sends eof.
func (ch *channel) CloseWrite() error {
	ch.mu.Lock()
	if ch.m.isClosed() {
		ch.mu.Unlock()
		return ch.m.closeErr
	}
	if ch.localEOF || ch.localClosed || ch.failed {
		ch.mu.Unlock()
		return nil
	}
	ch.localEOF = true
	ch.cond.Broadcast()
	ch.mu.Unlock()
	return ch.w.send(&frame.EOF{Ch: ch.id})
}

// CloseRead sends eor; buffered and later data is discarded.
func (ch *channel) CloseRead() error {
	ch.mu.Lock()
	if ch.m.isClosed() {
		ch.mu.Unlock()
		return ch.m.closeErr
	}
	if ch.localEOR || ch.localClosed || ch.failed {
		ch.mu.Unlock()
		return nil
	}
	ch.localEOR = true
	ch.rbuf.Reset()
	ch.ebuf.Reset()
	ch.cond.Broadcast()
	ch.mu.Unlock()
	return ch.w.send(&frame.EOR{Ch: ch.id})
}

// Close sends close, half-closes the stream and ends both directions
// locally at once. The stream is released when the peer's close arrives.
func (ch *channel) Close() error {
	ch.mu.Lock()
	if ch.m.isClosed() || ch.localClosed {
		ch.mu.Unlock()
		return nil
	}
	ch.localClosed = true
	ch.failLocked()
	ch.mu.Unlock()
	err := ch.w.send(&frame.Close{Ch: ch.id})
	ch.s.CloseWrite()
	return err
}

// Request implements mux.Channel.
func (ch *channel) Request(ctx context.Context, kind string, params frame.Params) (bool, frame.Params, error) {
	ch.mu.Lock()
	if ch.m.isClosed() {
		ch.mu.Unlock()
		return false, nil, ch.m.closeErr
	}
	if ch.failed || ch.localClosed {
		ch.mu.Unlock()
		return false, nil, mux.ErrClosed
	}
	ch.nextReq++
	id := ch.nextReq
	w := make(chan *frame.Reply, 1)
	ch.waiters[id] = w
	ch.mu.Unlock()
	if err := ch.w.send(&frame.Request{Ch: ch.id, ID: id, Kind_: kind, Params: params}); err != nil {
		ch.mu.Lock()
		delete(ch.waiters, id)
		ch.mu.Unlock()
		return false, nil, err
	}
	select {
	case r, ok := <-w:
		if !ok {
			if ch.m.isClosed() {
				return false, nil, ch.m.closeErr
			}
			return false, nil, mux.ErrClosed
		}
		return r.OK, r.Params, nil
	case <-ctx.Done():
		ch.mu.Lock()
		delete(ch.waiters, id)
		ch.mu.Unlock()
		return false, nil, ctx.Err()
	}
}
