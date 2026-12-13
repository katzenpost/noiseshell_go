//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"

	"github.com/katzenpost/noiseshell_go/transport"
)

// msgConn is the framework's two-way connection, message by message: a
// *pigeonservice.Session on noiseshd, the *voucher_router.Conn that
// pigeonservice.Dial returns on noisesh. Each message is one box.
type msgConn interface {
	Send(ctx context.Context, msg []byte) error
	Recv(ctx context.Context) ([]byte, error)
}

// Conn is a transport.Conn over one framework connection: a byte stream
// in boxes of pigeonhole_protocols' protocols/stream form, a flags byte
// (bit 0 on the sender's last box) and data.
type Conn struct {
	mc     msgConn
	max    int // data bytes per box
	rtt    time.Duration
	remote string

	writeMu sync.Mutex
	sentEnd bool // under writeMu
	readMu  sync.Mutex

	// rbuf is data read and not yet returned, eof whether the peer's end
	// box came; mu guards them.
	mu   sync.Mutex
	rbuf []byte
	eof  bool

	deadline deadlineValue
	// closeCtx ends with Close; every box operation derives from it.
	closeCtx    context.Context
	closeCancel context.CancelFunc
	closeOnce   sync.Once
	// endCtx bounds the end box Close sends: the listener's context on
	// noiseshd, so closing the listener stops it.
	endCtx context.Context
	// release runs once the end box is sent or given up on: noiseshd's
	// ends the framework session.
	release func()
	// done is closed after release.
	done chan struct{}
}

// deadlineValue is the SetDeadline time behind a mutex.
type deadlineValue struct {
	mu sync.Mutex
	t  time.Time
}

var _ transport.Conn = (*Conn)(nil)

// ErrNotStreamBox reports a box that is not of the stream form: the peer
// is not a noisesh endpoint.
var ErrNotStreamBox = errors.New("pigeonhole: peer sent a box that is not a stream box")

// newConn wraps mc; maxPlaintext is the box size, endCtx and release as
// in Conn.
func newConn(mc msgConn, maxPlaintext int, rtt time.Duration, remote string, endCtx context.Context, release func()) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	return &Conn{
		mc:          mc,
		max:         maxPlaintext - flagsSize,
		rtt:         rtt,
		remote:      remote,
		closeCtx:    ctx,
		closeCancel: cancel,
		endCtx:      endCtx,
		release:     release,
		done:        make(chan struct{}),
	}
}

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

// Write packs p into boxes and sends them in order; it returns once every
// box is stored (each one a mixnet round trip). A write cut short by Close
// or the deadline may have stored its box all the same, so the stream
// cannot go on after one; the layers above close the connection.
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	ctx, cancel := c.ctx()
	defer cancel()
	written := 0
	for len(p) > 0 {
		n := min(len(p), c.max)
		if err := c.mc.Send(ctx, stream.Encode(p[:n], false)); err != nil {
			return written, c.opError(err)
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

// Read returns buffered bytes, or waits for the peer's next box. After the
// peer's end box it returns io.EOF.
func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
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
		if len(p) == 0 {
			return 0, nil
		}
		ctx, cancel := c.ctx()
		box, err := c.mc.Recv(ctx)
		cancel()
		if err != nil {
			return 0, c.opError(err)
		}
		data, last, err := stream.Decode(box)
		if err != nil {
			return 0, ErrNotStreamBox
		}
		c.mu.Lock()
		c.rbuf = append(c.rbuf, data...)
		c.eof = last
		c.mu.Unlock()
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

// Close ends the connection locally: pending operations return at once.
// The end box, which tells the peer the stream is over, goes in the
// background, within endTimeout; the release (noiseshd's end of the
// framework session) follows it.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closeCancel()
		go c.finish(true)
	})
	return nil
}

// abort ends the connection without the end box, waiting for the release:
// the listener's shutdown.
func (c *Conn) abort() {
	c.closeOnce.Do(func() {
		c.closeCancel()
		c.finish(false)
	})
	<-c.done
}

func (c *Conn) finish(sendEnd bool) {
	defer close(c.done)
	if sendEnd {
		c.writeMu.Lock()
		if !c.sentEnd {
			c.sentEnd = true
			ctx, cancel := context.WithTimeout(c.endCtx, endTimeout)
			_ = c.mc.Send(ctx, stream.Encode(nil, true))
			cancel()
		}
		c.writeMu.Unlock()
	}
	if c.release != nil {
		c.release()
	}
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
	return transport.Caps{RTTHint: c.rtt, RecordSizeHint: c.max}
}

// Binding implements transport.Conn: none; the framework's capabilities
// authenticate nothing to Noise.
func (c *Conn) Binding() []byte { return nil }

// RemoteAddr implements transport.Conn: "pigeonhole:<service id>" on
// noisesh; on noiseshd, which learns nothing of the client,
// "pigeonhole:session-<random>" to tell its connections apart in logs.
func (c *Conn) RemoteAddr() string { return c.remote }
