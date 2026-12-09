package inbandmux

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// channel is one in-band channel. All fields are guarded by m.mu; cond is
// bound to it and wakes readers and writers.
type channel struct {
	m      *Mux
	id     uint32 // our id: the peer puts it in frames to us
	peerID uint32 // the peer's id: we put it in frames to the peer
	typ    string
	cond   *sync.Cond
	opened chan error // Open waits here; nil for accepted channels
	isOpen bool

	// Receive side.
	rbuf, ebuf bytes.Buffer
	recvWindow uint32 // bytes the peer may still send
	consumed   uint32 // read by the user, not yet credited back
	peerEOF    bool
	localEOR   bool

	// Send side.
	sendWindow uint32
	localEOF   bool
	peerEOR    bool

	localClosed, peerClosed bool
	failed                  bool

	reqs    chan *mux.Request
	nextReq uint32
	waiters map[uint32]chan *frame.Reply
}

var _ mux.Channel = (*channel)(nil)

func (ch *channel) ID() uint32                    { return ch.id }
func (ch *channel) Type() string                  { return ch.typ }
func (ch *channel) Requests() <-chan *mux.Request { return ch.reqs }

// receiveLocked appends peer bytes to buf after the window check.
func (ch *channel) receiveLocked(buf *bytes.Buffer, b []byte) error {
	if len(b) > int(ch.recvWindow) {
		return fmt.Errorf("%w: channel %d: %d bytes exceed window %d", mux.ErrProtocol, ch.id, len(b), ch.recvWindow)
	}
	ch.recvWindow -= uint32(len(b))
	if ch.localEOR || ch.failed {
		// We said we read no more; the bytes count against the window
		// but go nowhere.
		ch.creditLocked(uint32(len(b)))
		return nil
	}
	buf.Write(b)
	ch.cond.Broadcast()
	return nil
}

// creditLocked accounts n consumed bytes and sends credit past the threshold.
func (ch *channel) creditLocked(n uint32) {
	ch.consumed += n
	if ch.consumed >= ch.m.window/mux.CreditThresholdDivisor && !ch.peerClosed && !ch.localClosed {
		_ = ch.m.enqueueLocked(&frame.Credit{Ch: ch.peerID, N: ch.consumed})
		ch.recvWindow += ch.consumed
		ch.consumed = 0
	}
}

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

func (ch *channel) read(buf *bytes.Buffer, p []byte) (int, error) {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	for buf.Len() == 0 {
		switch {
		case m.isClosed():
			return 0, m.closeErr
		case ch.peerEOF || ch.peerClosed || ch.localEOR || ch.failed:
			return 0, io.EOF
		}
		ch.cond.Wait()
	}
	n, _ := buf.Read(p)
	ch.creditLocked(uint32(n))
	return n, nil
}

func (ch *channel) Read(p []byte) (int, error) { return ch.read(&ch.rbuf, p) }

func (ch *channel) write(mk func([]byte) frame.Frame, p []byte) (int, error) {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	written := 0
	for len(p) > 0 {
		for ch.sendWindow == 0 && !ch.peerEOR && !ch.failed && !ch.localEOF && !m.isClosed() {
			ch.cond.Wait()
		}
		switch {
		case m.isClosed():
			return written, m.closeErr
		case ch.failed || ch.localEOF || ch.localClosed:
			return written, mux.ErrClosed
		case ch.peerEOR:
			return written, mux.ErrPeerStoppedReading
		}
		n := len(p)
		if n > int(ch.sendWindow) {
			n = int(ch.sendWindow)
		}
		if n > m.maxData {
			n = m.maxData
		}
		if err := m.enqueueLocked(mk(append([]byte(nil), p[:n]...))); err != nil {
			return written, err
		}
		ch.sendWindow -= uint32(n)
		p = p[n:]
		written += n
	}
	return written, nil
}

func (ch *channel) Write(p []byte) (int, error) {
	return ch.write(func(b []byte) frame.Frame { return &frame.Data{Ch: ch.peerID, Bytes: b} }, p)
}

// stderr is the extended-data view of a channel.
type stderr struct{ ch *channel }

func (s stderr) Read(p []byte) (int, error) { return s.ch.read(&s.ch.ebuf, p) }
func (s stderr) Write(p []byte) (int, error) {
	return s.ch.write(func(b []byte) frame.Frame { return &frame.Stderr{Ch: s.ch.peerID, Bytes: b} }, p)
}

func (ch *channel) Stderr() io.ReadWriter { return stderr{ch} }

// CloseWrite sends eof.
func (ch *channel) CloseWrite() error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	if ch.localEOF || ch.localClosed || ch.failed {
		return nil
	}
	ch.localEOF = true
	ch.cond.Broadcast()
	return m.enqueueLocked(&frame.EOF{Ch: ch.peerID})
}

// CloseRead sends eor; buffered and later data is discarded.
func (ch *channel) CloseRead() error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	if ch.localEOR || ch.localClosed || ch.failed {
		return nil
	}
	ch.localEOR = true
	ch.rbuf.Reset()
	ch.ebuf.Reset()
	ch.cond.Broadcast()
	return m.enqueueLocked(&frame.EOR{Ch: ch.peerID})
}

// Close sends close and ends both directions locally at once.
func (ch *channel) Close() error {
	m := ch.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return nil
	}
	if ch.localClosed {
		return nil
	}
	ch.localClosed = true
	err := m.enqueueLocked(&frame.Close{Ch: ch.peerID})
	ch.failLocked()
	if ch.peerClosed {
		delete(m.channels, ch.id)
	}
	return err
}

// Request implements mux.Channel.
func (ch *channel) Request(ctx context.Context, kind string, params frame.Params) (bool, frame.Params, error) {
	m := ch.m
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return false, nil, m.closeErr
	}
	if ch.failed || ch.localClosed {
		m.mu.Unlock()
		return false, nil, mux.ErrClosed
	}
	ch.nextReq++
	id := ch.nextReq
	w := make(chan *frame.Reply, 1)
	ch.waiters[id] = w
	err := m.enqueueLocked(&frame.Request{Ch: ch.peerID, ID: id, Kind_: kind, Params: params})
	m.mu.Unlock()
	if err != nil {
		return false, nil, err
	}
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
		// The waiter stays registered (buffered) so the late reply is
		// taken and dropped rather than treated as a reply to an unknown
		// request, which would fail the connection.
		return false, nil, ctx.Err()
	}
}
