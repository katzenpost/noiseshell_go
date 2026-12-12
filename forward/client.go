package forward

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
)

// Errors of the client side.
var (
	// ErrRemoteRefused: the server answered tcpip_forward with failure.
	ErrRemoteRefused = errors.New("forward: remote port forwarding refused by the server")
	// ErrUnknownForward: a forwarded_tcp open for an address the client
	// never asked for.
	ErrUnknownForward = errors.New("forward: forwarded_tcp for an address not requested")
)

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

// Local serves one -L forward: every connection accepted on the spec's
// bind address opens a direct_tcp channel to the spec's host and port.
// It returns once ctx ends or the listener fails; the listener is closed.
func Local(ctx context.Context, m mux.Mux, sp Spec, log *slog.Logger) error {
	l, err := net.Listen("tcp", ListenAddr(sp.BindAddr, sp.BindPort))
	if err != nil {
		return err
	}
	return serveLocal(ctx, m, l, func(c net.Conn) (string, uint32, error) { return sp.Host, sp.Port, nil }, logger(log))
}

// Dynamic serves one -D forward: a SOCKS5 listener whose CONNECT requests
// open direct_tcp channels to the requested destination.
func Dynamic(ctx context.Context, m mux.Mux, sp Spec, log *slog.Logger) error {
	l, err := net.Listen("tcp", ListenAddr(sp.BindAddr, sp.BindPort))
	if err != nil {
		return err
	}
	return serveLocal(ctx, m, socksListener{l}, socksTarget, logger(log))
}

// ListenLocal is Local on a listener the caller opened (tests and port 0).
func ListenLocal(ctx context.Context, m mux.Mux, l net.Listener, sp Spec, log *slog.Logger) error {
	if sp.Dynamic {
		return serveLocal(ctx, m, socksListener{l}, socksTarget, logger(log))
	}
	return serveLocal(ctx, m, l, func(c net.Conn) (string, uint32, error) { return sp.Host, sp.Port, nil }, logger(log))
}

// targetFunc learns where an accepted connection wants to go (fixed for
// -L, negotiated for -D) and may write a refusal to it.
type targetFunc func(c net.Conn) (host string, port uint32, err error)

func serveLocal(ctx context.Context, m mux.Mux, l net.Listener, target targetFunc, log *slog.Logger) error {
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			host, port, err := target(c)
			if err != nil {
				log.Debug("forward target", "err", err)
				c.Close()
				return
			}
			oh, op := splitOrigin(c.RemoteAddr())
			params, err := Marshal(&DirectTCP{Host: host, Port: port, OrigHost: oh, OrigPort: op})
			if err != nil {
				c.Close()
				return
			}
			octx, cancel := context.WithTimeout(ctx, ConnectTimeout)
			ch, err := m.Open(octx, channel.TypeDirectTCP, params)
			cancel()
			if err != nil {
				log.Debug("direct_tcp refused", "host", host, "port", port, "err", err)
				if sc, ok := c.(*socksConn); ok {
					sc.refuse(err)
				}
				c.Close()
				return
			}
			if sc, ok := c.(*socksConn); ok {
				if err := sc.granted(); err != nil {
					ch.Close()
					c.Close()
					return
				}
			}
			Bridge(ch, c)
		}()
	}
}

// Remote asks the server to listen on the spec's bind address and port and
// returns the port it listens on (the spec's, or the one the server chose
// for 0). Forwarded connections arrive as forwarded_tcp opens, which
// ServeForwarded handles; register the spec with it first.
func Remote(ctx context.Context, m mux.Mux, sp Spec) (uint32, error) {
	params, err := Marshal(&TCPIPForward{Addr: sp.BindAddr, Port: sp.BindPort})
	if err != nil {
		return 0, err
	}
	ok, reply, err := m.Global(ctx, RequestTCPIPForward, params)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("%w: %s:%d", ErrRemoteRefused, sp.BindAddr, sp.BindPort)
	}
	port := sp.BindPort
	if len(reply) > 0 {
		var r TCPIPForwardReply
		if err := Unmarshal(reply, &r); err != nil {
			return 0, err
		}
		port = r.Port
	}
	return port, nil
}

// CancelRemote asks the server to stop listening.
func CancelRemote(ctx context.Context, m mux.Mux, addr string, port uint32) error {
	params, err := Marshal(&TCPIPForward{Addr: addr, Port: port})
	if err != nil {
		return err
	}
	ok, _, err := m.Global(ctx, RequestCancelTCPIPForward, params)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: cancel %s:%d", ErrRemoteRefused, addr, port)
	}
	return nil
}

// Forwards is the client's table of -R forwards: which local destination
// a forwarded_tcp open for a given server bind address and port goes to.
type Forwards struct {
	mu sync.Mutex
	by map[string]Spec // key: bindaddr:port as the server names them
}

// NewForwards returns an empty table.
func NewForwards() *Forwards { return &Forwards{by: map[string]Spec{}} }

// Add records that connections accepted on the server at bind:port (as
// Remote returned it) go to sp.Host:sp.Port.
func (f *Forwards) Add(bind string, port uint32, sp Spec) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.by[key(bind, port)] = sp
}

func key(bind string, port uint32) string { return fmt.Sprintf("%s:%d", bind, port) }

// Open serves one forwarded_tcp open: it connects to the destination the
// table names and bridges, or rejects.
func (f *Forwards) Open(in mux.Incoming) error {
	var p ForwardedTCP
	if err := Unmarshal(in.Params(), &p); err != nil {
		return in.Reject(mux.OpenErrRefused, rejectBadParams)
	}
	f.mu.Lock()
	sp, ok := f.by[key(p.BindAddr, p.BindPort)]
	f.mu.Unlock()
	if !ok {
		in.Reject(mux.OpenErrRefused, rejectNoForward)
		return ErrUnknownForward
	}
	// The connect may take ConnectTimeout: it runs on its own so the
	// server's other forwarded opens are not held up behind it.
	go func() {
		d := net.Dialer{Timeout: ConnectTimeout}
		c, err := d.Dial("tcp", ListenAddrDial(sp.Host, sp.Port))
		if err != nil {
			in.Reject(mux.OpenErrRefused, rejectConnect+": "+err.Error())
			return
		}
		ch, err := in.Accept()
		if err != nil {
			c.Close()
			return
		}
		Bridge(ch, c)
	}()
	return nil
}

// ListenAddrDial is host:port for dialing.
func ListenAddrDial(host string, port uint32) string {
	return net.JoinHostPort(host, fmt.Sprint(port))
}
