package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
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
	return &listener{l: l, network: network}, nil
}

// listener wraps a net.Listener.
type listener struct {
	l       net.Listener
	network string
}

func (l *listener) Accept(ctx context.Context) (transport.Conn, error) {
	// net.Listener has no context; a goroutine closes it on cancellation
	// only if the caller cancels, so watch ctx while blocked.
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := l.l.Accept()
		done <- result{c, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, r.err
		}
		return NewStream(r.c, transport.Caps{RTTHint: RTTHint}), nil
	case <-ctx.Done():
		l.l.Close()
		r := <-done
		if r.c != nil {
			r.c.Close()
		}
		return nil, ctx.Err()
	}
}

func (l *listener) Addr() string {
	if l.network == NetworkUnix {
		return SchemeUnix + l.l.Addr().String()
	}
	return SchemeTCP + l.l.Addr().String()
}

func (l *listener) Close() error { return l.l.Close() }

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
