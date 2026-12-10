//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Conn is one connection over a link: the boxes numbered seq in each
// direction. It is a transport.Conn.
type Conn struct {
	l   *link
	seq uint32

	// rbuf is data read and not yet returned; mu guards it.
	mu   sync.Mutex
	rbuf []byte
	// eof: the peer started a newer connection (server).
	eof bool

	deadline deadlineValue
	// closeCtx ends with Close; every box operation derives from it.
	closeCtx    context.Context
	closeCancel context.CancelFunc
	// release runs once on Close: the client's link lock, the server's
	// hand-back of the link to its listener.
	release   func()
	closeOnce sync.Once
}

// deadlineValue is the SetDeadline time behind a mutex.
type deadlineValue struct {
	mu sync.Mutex
	t  time.Time
}

var _ transport.Conn = (*Conn)(nil)

func (t *Transport) newConn(l *link, seq uint32, release func()) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	return &Conn{l: l, seq: seq, closeCtx: ctx, closeCancel: cancel, release: release}
}

// Seq is the connection's number on its link.
func (c *Conn) Seq() uint32 { return c.seq }

// ctx returns a context for one box operation: ended by Close and by the
// deadline, if any.
func (c *Conn) ctx() (context.Context, context.CancelFunc) {
	c.deadline.mu.Lock()
	d := c.deadline.t
	c.deadline.mu.Unlock()
	if d.IsZero() {
		return context.WithCancel(c.closeCtx)
	}
	return context.WithDeadline(c.closeCtx, d)
}

// Write packs p into boxes and writes them in order; it returns once every
// box is stored (each one a mixnet round trip).
func (c *Conn) Write(p []byte) (int, error) {
	c.l.writeMu.Lock()
	defer c.l.writeMu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	ctx, cancel := c.ctx()
	defer cancel()
	size := c.l.payload()
	written := 0
	for len(p) > 0 {
		n := min(len(p), size)
		if err := c.l.writeBox(ctx, c.seq, p[:n]); err != nil {
			return written, c.opError(err)
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

// Read returns buffered bytes, or waits for the peer's next box of this
// connection. Boxes of earlier connections are skipped; a box of a later
// one ends this connection with io.EOF on the server, where it starts the
// next, and is an error on the client.
func (c *Conn) Read(p []byte) (int, error) {
	c.l.readMu.Lock()
	defer c.l.readMu.Unlock()
	c.mu.Lock()
	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.mu.Unlock()
		return n, nil
	}
	eof := c.eof
	c.mu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	if eof {
		return 0, io.EOF
	}
	ctx, cancel := c.ctx()
	defer cancel()
	for {
		b, err := c.l.readBox(ctx)
		if err != nil {
			return 0, c.opError(err)
		}
		switch {
		case b.seq < c.seq:
			if err := c.l.advance(b.next); err != nil {
				return 0, err
			}
			continue
		case b.seq > c.seq && c.l.client:
			return 0, ErrPeerAhead
		case b.seq > c.seq:
			c.l.hold(b)
			c.mu.Lock()
			c.eof = true
			c.mu.Unlock()
			return 0, io.EOF
		}
		if err := c.l.advance(b.next); err != nil {
			return 0, err
		}
		c.mu.Lock()
		c.rbuf = append(c.rbuf, b.data...)
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.mu.Unlock()
		if n == 0 && len(p) > 0 {
			continue // an empty box
		}
		return n, nil
	}
}

// opError maps a cancelled operation to the error net.Conn callers expect.
func (c *Conn) opError(err error) error {
	switch {
	case c.isClosed():
		return io.ErrClosedPipe
	case errors.Is(err, context.DeadlineExceeded):
		return errDeadline
	}
	return err
}

// errDeadline is the timeout error, which reports Timeout() as net does.
var errDeadline = &timeoutError{}

type timeoutError struct{}

func (*timeoutError) Error() string   { return "pigeonhole: i/o timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }

func (c *Conn) isClosed() bool { return c.closeCtx.Err() != nil }

// Close ends the connection locally: pending operations return and the
// link is released (the client's lock, the server's listener takes the
// link back). The link and its position stay in the store.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closeCancel()
		if c.release != nil {
			c.release()
		}
	})
	return nil
}

// SetDeadline implements transport.Conn: a zero time clears it.
func (c *Conn) SetDeadline(t time.Time) error {
	c.deadline.mu.Lock()
	c.deadline.t = t
	c.deadline.mu.Unlock()
	return nil
}

// Caps implements transport.Conn: a long RTT and records that fill a box.
func (c *Conn) Caps() transport.Caps {
	return transport.Caps{RTTHint: c.l.t.rtt, RecordSizeHint: c.l.payload()}
}

// Binding implements transport.Conn: none; the link's capabilities
// authenticate nothing to Noise.
func (c *Conn) Binding() []byte { return nil }

// RemoteAddr implements transport.Conn: "pigeonhole:<label>", the client's
// link label or, on the server, the name the operator gave the voucher.
func (c *Conn) RemoteAddr() string { return c.l.remote }
