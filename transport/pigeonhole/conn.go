package pigeonhole

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/pigeonservice/common"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Conn is one connection: a stream this side writes and a stream the peer
// writes, each advanced box by box. It is a transport.Conn.
type Conn struct {
	t  *Transport
	id string // state store key suffix

	writeCap *bacap.WriteCap
	readCap  *bacap.ReadCap

	// mu guards the indices (saved after every box) and the read buffer.
	mu       sync.Mutex
	writeIdx *bacap.MessageBoxIndex
	readIdx  *bacap.MessageBoxIndex
	rbuf     []byte

	// One box operation at a time per direction.
	readMu, writeMu sync.Mutex

	deadline deadlineValue
	// closeCtx ends with Close; every box operation derives from it.
	closeCtx    context.Context
	closeCancel context.CancelFunc
	remote      string
}

// deadlineValue is the SetDeadline time behind a mutex.
type deadlineValue struct {
	mu sync.Mutex
	t  time.Time
}

var _ transport.Conn = (*Conn)(nil)

func (t *Transport) newConn(id string, wc *bacap.WriteCap, widx *bacap.MessageBoxIndex, rc *bacap.ReadCap, ridx *bacap.MessageBoxIndex, remote string) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	return &Conn{t: t, id: id, writeCap: wc, writeIdx: widx, readCap: rc, readIdx: ridx, closeCtx: ctx, closeCancel: cancel, remote: remote}
}

// ID is the key the connection's state is saved under; Resume takes it.
func (c *Conn) ID() string { return c.id }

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

// payload is the usable bytes per box. The box's own u16be length bounds
// it; the stream's Noise records (u32be-prefixed, up to
// noise.MaxMessageSize) simply span as many boxes as they need.
func (c *Conn) payload() int { return min(c.t.ph.MaxPlaintext()-lengthPrefixSize, maxBoxData) }

// Write packs p into boxes and writes them in order; it returns once every
// box is stored (each one a mixnet round trip).
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	ctx, cancel := c.ctx()
	defer cancel()
	size := c.payload()
	written := 0
	for len(p) > 0 {
		n := min(len(p), size)
		box := make([]byte, c.t.ph.MaxPlaintext())
		binary.BigEndian.PutUint16(box, uint16(n))
		copy(box[lengthPrefixSize:], p[:n])
		c.mu.Lock()
		idx := c.writeIdx
		c.mu.Unlock()
		next, err := common.WriteRetry(ctx, c.t.ph, c.writeCap, idx, box)
		if err != nil {
			return written, c.opError(err)
		}
		c.mu.Lock()
		c.writeIdx = next
		c.mu.Unlock()
		if err := c.save(); err != nil {
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

// Read returns buffered bytes, or waits for the peer's next box.
func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.mu.Unlock()
		return n, nil
	}
	idx := c.readIdx
	c.mu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	ctx, cancel := c.ctx()
	defer cancel()
	for {
		box, next, err := common.ReadWait(ctx, c.t.ph, c.readCap, idx, c.t.poll)
		if errors.Is(err, common.ErrTombstone) {
			// A tombstoned box is skipped.
			c.mu.Lock()
			c.readIdx = next
			c.mu.Unlock()
			idx = next
			if err := c.save(); err != nil {
				return 0, err
			}
			continue
		}
		if err != nil {
			return 0, c.opError(err)
		}
		if len(box) < lengthPrefixSize {
			return 0, fmt.Errorf("pigeonhole: box of %d bytes", len(box))
		}
		n := int(binary.BigEndian.Uint16(box))
		if n > len(box)-lengthPrefixSize {
			return 0, fmt.Errorf("pigeonhole: box length %d exceeds %d", n, len(box)-lengthPrefixSize)
		}
		c.mu.Lock()
		c.readIdx = next
		c.rbuf = append(c.rbuf, box[lengthPrefixSize:lengthPrefixSize+n]...)
		m := copy(p, c.rbuf)
		c.rbuf = c.rbuf[m:]
		c.mu.Unlock()
		if err := c.save(); err != nil {
			return m, err
		}
		return m, nil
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

// save persists the indices.
func (c *Conn) save() error {
	c.mu.Lock()
	st, err := c.stateLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	b, err := marshal(st)
	if err != nil {
		return err
	}
	return c.t.store.Save(keyConnPrefix+c.id, b)
}

func (c *Conn) stateLocked() (*connState, error) {
	var st connState
	var err error
	if st.WriteCap, err = c.writeCap.MarshalBinary(); err != nil {
		return nil, err
	}
	if st.WriteIdx, err = c.writeIdx.MarshalBinary(); err != nil {
		return nil, err
	}
	if st.ReadCap, err = c.readCap.MarshalBinary(); err != nil {
		return nil, err
	}
	if st.ReadIdx, err = c.readIdx.MarshalBinary(); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Conn) isClosed() bool { return c.closeCtx.Err() != nil }

// Close ends the connection locally: pending operations return, the state
// stays in the store for Resume.
func (c *Conn) Close() error {
	c.closeCancel()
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
	return transport.Caps{RTTHint: c.t.rtt, RecordSizeHint: c.payload()}
}

// Binding implements transport.Conn: none (the capabilities authenticate
// nothing an attacker could not also hold).
func (c *Conn) Binding() []byte { return nil }

// RemoteAddr implements transport.Conn.
func (c *Conn) RemoteAddr() string { return c.remote }
