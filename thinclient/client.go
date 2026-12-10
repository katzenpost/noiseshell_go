//go:build pigeonhole

package thinclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// Client is one connection to kpclientd. Its methods may be called from
// several goroutines; each request carries its own QueryID and waits for
// the reply that echoes it, so requests overlap freely, as they do in the
// daemon.
type Client struct {
	conn    net.Conn
	writeMu sync.Mutex

	mu       sync.Mutex
	pending  map[QueryID]chan *Response
	status   ConnectionStatusEvent
	pkiDoc   []byte
	shutdown bool
	err      error

	token   [SessionTokenLength]byte
	appID   []byte
	resumed bool

	// done closes when the reader stops: the socket ended or Close ran.
	done      chan struct{}
	closeOnce sync.Once
}

// Dial connects to the daemon at address, which is a unix socket path, or
// "unix:<path>", or "tcp:<host:port>", and performs the handshake. The
// context bounds the whole of that; without a deadline,
// DefaultHandshakeTimeout applies.
func Dial(ctx context.Context, address string) (*Client, error) {
	network, addr := splitAddress(address)
	ctx, cancel := handshakeContext(ctx)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("thinclient: %w", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		// As upstream: small frames should not wait on a coalesce timer.
		tc.SetNoDelay(true)
	}
	c, err := Handshake(ctx, conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// splitAddress maps an address to a network and dial string.
func splitAddress(address string) (network, addr string) {
	switch {
	case strings.HasPrefix(address, AddrPrefixTCP):
		return "tcp", strings.TrimPrefix(address, AddrPrefixTCP)
	case strings.HasPrefix(address, AddrPrefixUnix):
		return "unix", strings.TrimPrefix(address, AddrPrefixUnix)
	}
	return "unix", address
}

// handshakeContext gives ctx a deadline if it has none.
func handshakeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, DefaultHandshakeTimeout)
}

// Handshake runs the connection handshake over an established connection
// and starts the reader; on error the connection is left to the caller.
// The daemon sends a ConnectionStatusEvent with the geometries, then a
// NewPKIDocumentEvent; the client sends its SessionToken and receives a
// SessionTokenReply. Other messages arriving meanwhile are absorbed.
func Handshake(ctx context.Context, conn net.Conn) (*Client, error) {
	ctx, cancel := handshakeContext(ctx)
	defer cancel()
	c := &Client{conn: conn, pending: make(map[QueryID]chan *Response), done: make(chan struct{})}
	if _, err := rand.Read(c.token[:]); err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	status, err := c.readHandshake(func(r *Response) bool { return r.ConnectionStatusEvent != nil }, "ConnectionStatusEvent")
	if err != nil {
		return nil, err
	}
	if status.ConnectionStatusEvent.SphinxGeometry == nil || status.ConnectionStatusEvent.PigeonholeGeometry == nil {
		return nil, ErrIncompatibleDaemon
	}
	if _, err := c.readHandshake(func(r *Response) bool { return r.NewPKIDocumentEvent != nil }, "NewPKIDocumentEvent"); err != nil {
		return nil, err
	}
	if err := c.write(&Request{SessionToken: &SessionToken{ClientInstanceToken: c.token}}); err != nil {
		return nil, fmt.Errorf("%w: SessionToken: %w", ErrHandshake, err)
	}
	reply, err := c.readHandshake(func(r *Response) bool { return r.SessionTokenReply != nil }, "SessionTokenReply")
	if err != nil {
		return nil, err
	}
	c.appID = reply.SessionTokenReply.AppID
	c.resumed = reply.SessionTokenReply.Resumed
	conn.SetDeadline(time.Time{})
	go c.reader()
	return c, nil
}

// readHandshake reads until want matches, absorbing status and PKI events
// and discarding anything else, for at most MaxHandshakeMessages.
func (c *Client) readHandshake(want func(*Response) bool, expected string) (*Response, error) {
	for i := 0; i < MaxHandshakeMessages; i++ {
		var r Response
		if err := ReadFrame(c.conn, &r); err != nil {
			return nil, fmt.Errorf("%w: waiting for %s: %w", ErrHandshake, expected, err)
		}
		c.absorb(&r)
		if want(&r) {
			return &r, nil
		}
	}
	return nil, fmt.Errorf("%w: no %s in the first %d messages", ErrHandshake, expected, MaxHandshakeMessages)
}

// absorb records what an event tells us about the daemon.
func (c *Client) absorb(r *Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case r.ConnectionStatusEvent != nil:
		e := r.ConnectionStatusEvent
		c.status.IsConnected = e.IsConnected
		c.status.InstanceToken = e.InstanceToken
		if e.SphinxGeometry != nil {
			c.status.SphinxGeometry = e.SphinxGeometry
		}
		if e.PigeonholeGeometry != nil {
			c.status.PigeonholeGeometry = e.PigeonholeGeometry
		}
	case r.NewPKIDocumentEvent != nil:
		if len(r.NewPKIDocumentEvent.Payload) > 0 {
			c.pkiDoc = r.NewPKIDocumentEvent.Payload
		}
	case r.ShutdownEvent != nil:
		c.shutdown = true
	}
}

// reader delivers replies to their waiting requests until the socket ends.
func (c *Client) reader() {
	for {
		var r Response
		if err := ReadFrame(c.conn, &r); err != nil {
			c.fail(err)
			return
		}
		c.absorb(&r)
		if id, ok := r.queryID(); ok && id != nil {
			c.mu.Lock()
			ch := c.pending[*id]
			c.mu.Unlock()
			if ch != nil {
				select {
				case ch <- &r:
				default: // a second reply to one QueryID is dropped
				}
			}
		}
	}
}

// fail ends the client: waiting requests return err.
func (c *Client) fail(err error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.shutdown {
			err = fmt.Errorf("%w: daemon shut down", ErrClosed)
		} else if err != nil && !errors.Is(err, ErrClosed) {
			err = fmt.Errorf("%w: %w", ErrClosed, err)
		}
		c.err = err
		c.mu.Unlock()
		c.conn.Close()
		close(c.done)
	})
}

// Close tells the daemon the client is leaving and closes the socket;
// pending requests return ErrClosed.
func (c *Client) Close() error {
	select {
	case <-c.done:
		return nil
	default:
	}
	c.conn.SetWriteDeadline(time.Now().Add(CancelTimeout))
	err := c.write(&Request{ThinClose: &ThinClose{}})
	c.fail(ErrClosed)
	if err != nil {
		return err
	}
	return nil
}

// Done closes when the connection has ended; Err then says why.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err is why the connection ended, nil while it is up.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// write sends one request.
func (c *Client) write(req *Request) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteFrame(c.conn, req)
}

// call sends a request carrying id and waits for the reply that echoes it,
// or for ctx to end, or for the connection to end.
func (c *Client) call(ctx context.Context, id *QueryID, req *Request) (*Response, error) {
	ch := make(chan *Response, 1)
	c.mu.Lock()
	closed := c.err != nil
	if !closed {
		c.pending[*id] = ch
	}
	c.mu.Unlock()
	if closed {
		return nil, c.Err()
	}
	defer func() {
		c.mu.Lock()
		delete(c.pending, *id)
		c.mu.Unlock()
	}()
	if err := c.write(req); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.Err()
	}
}

// newQueryID is a random QueryID.
func newQueryID() (*QueryID, error) {
	var id QueryID
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	return &id, nil
}

// IsConnected reports the daemon's last word on its own mixnet connection.
// Requests that need no mixnet traffic work while it is false.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.IsConnected
}

// PigeonholeGeometry is the box geometry the daemon announced.
func (c *Client) PigeonholeGeometry() *PigeonholeGeometry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.PigeonholeGeometry
}

// SphinxGeometry is the packet geometry the daemon announced.
func (c *Client) SphinxGeometry() *SphinxGeometry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.SphinxGeometry
}

// PKIDocument is the daemon's latest PKI document as CBOR, stripped of
// signatures; nil while the daemon has none. This package does not parse
// it.
func (c *Client) PKIDocument() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pkiDoc
}

// InstanceToken is this client's session token; DaemonInstanceToken the
// daemon's, which changes when the daemon restarts.
func (c *Client) InstanceToken() [SessionTokenLength]byte { return c.token }

// DaemonInstanceToken is the daemon's instance token.
func (c *Client) DaemonInstanceToken() [SessionTokenLength]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.InstanceToken
}

// AppID is the identity the daemon gave this client; Resumed says whether
// it recognised the token from an earlier connection.
func (c *Client) AppID() []byte { return c.appID }

// Resumed reports whether the daemon resumed an earlier session.
func (c *Client) Resumed() bool { return c.resumed }
