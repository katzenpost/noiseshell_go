package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// ErrAddress is a listen or dial address that is neither "tcp:host:port"
// nor "unix:/path" (nor, for dial, "host:port").
var ErrAddress = errors.New("tcp: address must be tcp:host:port or unix:/path")

// Transport dials and listens on TCP and unix sockets.
type Transport struct {
	dialer net.Dialer
}

var _ transport.Transport = (*Transport)(nil)

// New is the registered constructor; Options are unused.
func New(_ transport.Options) (transport.Transport, error) {
	return &Transport{}, nil
}

// SplitAddress maps an address to its net network and address. Without a
// scheme prefix the network is tcp (dial addresses from [[host]] entries).
func SplitAddress(addr string) (network, address string, err error) {
	switch {
	case strings.HasPrefix(addr, SchemeTCP):
		network, address = NetworkTCP, strings.TrimPrefix(addr, SchemeTCP)
	case strings.HasPrefix(addr, SchemeUnix):
		network, address = NetworkUnix, strings.TrimPrefix(addr, SchemeUnix)
	default:
		network, address = NetworkTCP, addr
	}
	if address == "" {
		return "", "", fmt.Errorf("%w: %q", ErrAddress, addr)
	}
	return network, address, nil
}

// Dial implements transport.Dialer.
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	network, address, err := SplitAddress(addr)
	if err != nil {
		return nil, err
	}
	c, err := t.dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return NewStream(c, transport.Caps{RTTHint: RTTHint}), nil
}

// Listen implements transport.Transport.
func (t *Transport) Listen(ctx context.Context, addr string) (transport.Listener, error) {
	network, address, err := SplitAddress(addr)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{}
	l, err := lc.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &listener{l: l, network: network, results: make(chan acceptResult), closed: make(chan struct{})}, nil
}

// listener wraps a net.Listener. net.Listener.Accept takes no context, so
// one goroutine (started by the first Accept, ended by Close) accepts in
// a loop and hands each connection to whichever Accept call is waiting;
// cancelling an Accept abandons that call only, and a connection that
// arrives meanwhile waits for the next one.
type listener struct {
	l       net.Listener
	network string

	start     sync.Once
	results   chan acceptResult
	closed    chan struct{}
	closeOnce sync.Once
}

type acceptResult struct {
	c   net.Conn
	err error
}

func (l *listener) loop() {
	for {
		c, err := l.l.Accept()
		select {
		case l.results <- acceptResult{c, err}:
		case <-l.closed:
			if c != nil {
				c.Close()
			}
			return
		}
		if errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

func (l *listener) Accept(ctx context.Context) (transport.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	l.start.Do(func() { go l.loop() })
	select {
	case r := <-l.results:
		if r.err != nil {
			return nil, r.err
		}
		return NewStream(r.c, transport.Caps{RTTHint: RTTHint}), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *listener) Addr() string {
	if l.network == NetworkUnix {
		return SchemeUnix + l.l.Addr().String()
	}
	return SchemeTCP + l.l.Addr().String()
}

func (l *listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.closed)
		err = l.l.Close()
	})
	return err
}

// Stream is a transport.Conn over a net.Conn. It is a bare stream: no
// Binding, no native streams.
type Stream struct {
	net.Conn
	caps transport.Caps
}

var _ transport.Conn = (*Stream)(nil)

// NewStream wraps c. socks uses it for proxied connections with its own
// Caps.
func NewStream(c net.Conn, caps transport.Caps) *Stream {
	return &Stream{Conn: c, caps: caps}
}

// Caps implements transport.Conn.
func (s *Stream) Caps() transport.Caps { return s.caps }

// Binding implements transport.Conn; a bare stream has none.
func (s *Stream) Binding() []byte { return nil }

// RemoteAddr implements transport.Conn.
func (s *Stream) RemoteAddr() string { return s.Conn.RemoteAddr().String() }

// SetDeadline implements transport.Conn.
func (s *Stream) SetDeadline(t time.Time) error { return s.Conn.SetDeadline(t) }
