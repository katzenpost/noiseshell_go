package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// ErrOpenRefused is returned by the session side's OpenStream when the
// transport could not open a real stream.
var ErrOpenRefused = errors.New("relay: the transport could not open a stream")

// framedConn is one end of the framed relay over a socketpair. On the
// session side it is the transport.Conn the multiplexer runs on; on the
// transport side Bridge drives it against the real connection.
type framedConn struct {
	f    *os.File
	fw   *frameWriter
	caps transport.Caps

	ctrl *stream

	mu       sync.Mutex
	streams  map[uint64]*stream
	accept   chan *stream
	closed   chan struct{}
	once     sync.Once
	closeErr error

	// Session side: opens awaiting the transport's reply, by token.
	opens     map[uint64]chan *stream
	nextToken uint64
	// Transport side: Bridge sets it (under mu) to open a real stream for
	// a token.
	onOpenRequest func(token uint64)
}

var (
	_ transport.Conn        = (*framedConn)(nil)
	_ transport.Multiplexed = (*framedConn)(nil)
)

func newFramed(f *os.File, caps transport.Caps) *framedConn {
	c := &framedConn{
		f:       f,
		fw:      &frameWriter{w: f},
		caps:    caps,
		streams: map[uint64]*stream{},
		accept:  make(chan *stream, 64),
		closed:  make(chan struct{}),
		opens:   map[uint64]chan *stream{},
	}
	c.ctrl = newStream(controlStreamID, c.fw)
	c.streams[controlStreamID] = c.ctrl
	go c.readLoop()
	return c
}

func (c *framedConn) readLoop() {
	for {
		id, flag, payload, err := readFrame(c.f)
		if err != nil {
			c.fail(err)
			return
		}
		switch flag {
		case flagOpen:
			c.mu.Lock()
			s, ok := c.streams[id]
			if !ok {
				s = newStream(id, c.fw)
				c.streams[id] = s
				c.mu.Unlock()
				select {
				case c.accept <- s:
				case <-c.closed:
				}
			} else {
				c.mu.Unlock()
			}
		case flagData:
			if s := c.lookup(id); s != nil {
				s.deliver(payload)
			}
		case flagFin:
			if s := c.lookup(id); s != nil {
				s.peerClosed(false)
			}
		case flagReset:
			if s := c.lookup(id); s != nil {
				s.peerClosed(true)
			}
		case flagOpenRequest:
			c.mu.Lock()
			cb := c.onOpenRequest
			c.mu.Unlock()
			if cb != nil {
				go cb(id)
			}
		case flagOpenReply:
			// Register the stream here, before any data frame for it can be
			// read, then hand it to the waiting OpenStream.
			c.mu.Lock()
			w, ok := c.opens[id]
			delete(c.opens, id)
			var s *stream
			if ok && len(payload) == openReplySize {
				real := binary.BigEndian.Uint64(payload)
				if _, dup := c.streams[real]; !dup {
					s = newStream(real, c.fw)
					c.streams[real] = s
				}
			}
			c.mu.Unlock()
			if ok {
				w <- s
			}
		}
	}
}

func (c *framedConn) lookup(id uint64) *stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

// openWithID registers a locally opened stream of a known id and tells the
// peer. Bridge uses it for each real stream it accepts.
func (c *framedConn) openWithID(id uint64) (*stream, error) {
	c.mu.Lock()
	if _, ok := c.streams[id]; ok {
		c.mu.Unlock()
		return nil, errors.New("relay: stream id already open")
	}
	s := newStream(id, c.fw)
	c.streams[id] = s
	c.mu.Unlock()
	if err := c.fw.write(id, flagOpen, nil); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *framedConn) fail(err error) {
	c.once.Do(func() {
		c.closeErr = err
		close(c.closed)
		c.mu.Lock()
		for _, s := range c.streams {
			s.fail()
		}
		c.mu.Unlock()
		c.f.Close()
	})
}

// Read and Write act on the control stream.
func (c *framedConn) Read(p []byte) (int, error)  { return c.ctrl.Read(p) }
func (c *framedConn) Write(p []byte) (int, error) { return c.ctrl.Write(p) }

// Close ends the relay.
func (c *framedConn) Close() error {
	c.fail(io.ErrClosedPipe)
	return nil
}

// Caps implements transport.Conn.
func (c *framedConn) Caps() transport.Caps { return c.caps }

// Binding implements transport.Conn: the handshake already ran; a relayed
// connection has no binding of its own.
func (c *framedConn) Binding() []byte { return nil }

// RemoteAddr implements transport.Conn.
func (c *framedConn) RemoteAddr() string { return "relay" }

// SetDeadline implements transport.Conn; the session side sets none.
func (c *framedConn) SetDeadline(time.Time) error { return nil }

// OpenStream implements transport.Multiplexed on the session side: the
// transport opens the real stream and reports its id, which both ends then
// use, so the session's per-stream keys match the client's.
func (c *framedConn) OpenStream(ctx context.Context) (transport.Stream, error) {
	w := make(chan *stream, 1)
	c.mu.Lock()
	c.nextToken++
	token := c.nextToken
	c.opens[token] = w
	c.mu.Unlock()
	if err := c.fw.write(token, flagOpenRequest, nil); err != nil {
		c.mu.Lock()
		delete(c.opens, token)
		c.mu.Unlock()
		return nil, err
	}
	select {
	case s := <-w:
		if s == nil {
			return nil, ErrOpenRefused
		}
		return s, nil
	case <-c.closed:
		return nil, c.closeErr
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.opens, token)
		c.mu.Unlock()
		return nil, ctx.Err()
	}
}

// registerStream records a stream the transport side opened itself, without
// an open frame; the open reply tells the session its id.
func (c *framedConn) registerStream(id uint64) (*stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.streams[id]; ok {
		return nil, errors.New("relay: stream id already open")
	}
	s := newStream(id, c.fw)
	c.streams[id] = s
	return s, nil
}

// AcceptStream implements transport.Multiplexed.
func (c *framedConn) AcceptStream(ctx context.Context) (transport.Stream, error) {
	select {
	case s := <-c.accept:
		return s, nil
	case <-c.closed:
		return nil, c.closeErr
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Conn wraps the session side of a socketpair. framed selects the
// multiplexed relay (quic) or the plain byte relay (tcp, socks). The
// returned transport.Conn implements transport.Multiplexed only when
// framed, so conn.NewServer picks nativemux or inbandmux to match.
func Conn(f *os.File, caps transport.Caps, framed bool) transport.Conn {
	if framed {
		return newFramed(f, caps)
	}
	return &plainConn{f: f, caps: caps}
}
