package forward

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
)

// Policy is the server's [forwarding] table (sshd's AllowTcpForwarding
// split in two, and GatewayPorts).
type Policy struct {
	// AllowLocal permits direct_tcp opens (the client's -L and -D; the
	// wire cannot tell them apart, as sshd cannot).
	AllowLocal bool
	// AllowRemote permits tcpip_forward (the client's -R).
	AllowRemote bool
	// GatewayPorts lets a tcpip_forward bind to other than the loopback
	// address; otherwise every remote forward listens on loopback.
	GatewayPorts bool
}

// Server serves one connection's forwards on the server side: direct_tcp
// opens and the tcpip_forward globals. It runs as the user.
type Server struct {
	Policy Policy
	Log    *slog.Logger

	mu        sync.Mutex
	listeners map[string]*remoteListener // key: addr:port as requested
	wg        sync.WaitGroup
}

// remoteListener is one tcpip_forward in effect.
type remoteListener struct {
	l        net.Listener
	bindAddr string
	bindPort uint32
}

// NewServer returns a Server for one connection.
func NewServer(p Policy, log *slog.Logger) *Server {
	return &Server{Policy: p, Log: logger(log), listeners: map[string]*remoteListener{}}
}

// OpenDirect is the channel.Opener for direct_tcp: connect and bridge.
func (s *Server) OpenDirect(in mux.Incoming) error {
	if !s.Policy.AllowLocal {
		return in.Reject(mux.OpenErrRefused, rejectNotAllowed)
	}
	var p DirectTCP
	if err := Unmarshal(in.Params(), &p); err != nil {
		return in.Reject(mux.OpenErrRefused, rejectBadParams)
	}
	if p.Port == 0 || p.Port > MaxPort || p.Host == "" {
		return in.Reject(mux.OpenErrRefused, rejectBadParams)
	}
	// The connect may take ConnectTimeout: it runs on its own so the
	// connection's other opens are not held up behind it.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		d := net.Dialer{Timeout: ConnectTimeout}
		c, err := d.Dial("tcp", ListenAddrDial(p.Host, p.Port))
		if err != nil {
			s.Log.Debug("direct_tcp connect failed", "host", p.Host, "port", p.Port, "err", err)
			in.Reject(mux.OpenErrRefused, rejectConnect+": "+err.Error())
			return
		}
		ch, err := in.Accept()
		if err != nil {
			s.Log.Debug("direct_tcp accept failed", "err", err)
			c.Close()
			return
		}
		s.Log.Debug("direct_tcp", "host", p.Host, "port", p.Port, "origin", p.OrigHost)
		Bridge(ch, c)
	}()
	return nil
}

// ServeGlobals answers tcpip_forward and cancel_tcpip_forward from m's
// Globals until it closes, opening forwarded_tcp channels for accepted
// connections; other global kinds are answered false. It returns when the
// connection ends; every listener is closed then.
func (s *Server) ServeGlobals(ctx context.Context, m mux.Mux) {
	defer s.closeAll()
	for {
		var req *mux.Request
		var ok bool
		select {
		case req, ok = <-m.Globals():
		case <-ctx.Done():
			return
		}
		if !ok {
			return
		}
		switch req.Kind {
		case RequestTCPIPForward:
			s.forward(ctx, m, req)
		case RequestCancelTCPIPForward:
			s.cancel(req)
		default:
			req.Reply(false, nil)
		}
	}
}

// forward starts one remote listener.
func (s *Server) forward(ctx context.Context, m mux.Mux, req *mux.Request) {
	var p TCPIPForward
	if err := Unmarshal(req.Params, &p); err != nil || p.Port > MaxPort {
		req.Reply(false, nil)
		return
	}
	if !s.Policy.AllowRemote {
		s.Log.Debug("tcpip_forward refused by policy", "addr", p.Addr, "port", p.Port)
		req.Reply(false, nil)
		return
	}
	bind := p.Addr
	if !s.Policy.GatewayPorts && bind != LoopbackBind && bind != "" {
		// sshd GatewayPorts no: the client's address is overridden.
		bind = LoopbackBind
	}
	s.mu.Lock()
	if len(s.listeners) >= MaxRemoteForwards {
		s.mu.Unlock()
		req.Reply(false, nil)
		return
	}
	s.mu.Unlock()
	l, err := net.Listen("tcp", ListenAddr(bind, p.Port))
	if err != nil {
		s.Log.Debug("tcpip_forward listen failed", "addr", bind, "port", p.Port, "err", err)
		req.Reply(false, nil)
		return
	}
	_, port := splitOrigin(l.Addr())
	rl := &remoteListener{l: l, bindAddr: p.Addr, bindPort: port}
	s.mu.Lock()
	if _, dup := s.listeners[key(p.Addr, port)]; dup {
		s.mu.Unlock()
		l.Close()
		req.Reply(false, nil)
		return
	}
	s.listeners[key(p.Addr, port)] = rl
	s.mu.Unlock()
	reply, err := Marshal(&TCPIPForwardReply{Port: port})
	if err != nil {
		req.Reply(false, nil)
		return
	}
	s.Log.Debug("tcpip_forward", "addr", bind, "port", port)
	req.Reply(true, reply)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.accept(ctx, m, rl)
	}()
}

// accept opens a forwarded_tcp channel for each connection.
// An error other than the listener closing (EMFILE, say) is retried after
// a growing pause, as net/http does, rather than leaving the port bound
// and unserved.
func (s *Server) accept(ctx context.Context, m mux.Mux, rl *remoteListener) {
	var pause time.Duration
	for {
		c, err := rl.l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			pause = min(max(2*pause, AcceptRetryMin), AcceptRetryMax)
			s.Log.Debug("tcpip_forward accept failed; retrying", "err", err, "in", pause)
			select {
			case <-time.After(pause):
				continue
			case <-ctx.Done():
				return
			}
		}
		pause = 0
		oh, op := splitOrigin(c.RemoteAddr())
		params, err := Marshal(&ForwardedTCP{BindAddr: rl.bindAddr, BindPort: rl.bindPort, OrigHost: oh, OrigPort: op})
		if err != nil {
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			octx, cancel := context.WithTimeout(ctx, ConnectTimeout)
			ch, err := m.Open(octx, channel.TypeForwardedTCP, params)
			cancel()
			if err != nil {
				s.Log.Debug("forwarded_tcp refused", "err", err)
				c.Close()
				return
			}
			Bridge(ch, c)
		}()
	}
}

// cancel stops one remote listener.
func (s *Server) cancel(req *mux.Request) {
	var p TCPIPForward
	if err := Unmarshal(req.Params, &p); err != nil {
		req.Reply(false, nil)
		return
	}
	s.mu.Lock()
	rl, ok := s.listeners[key(p.Addr, p.Port)]
	if ok {
		delete(s.listeners, key(p.Addr, p.Port))
	}
	s.mu.Unlock()
	if !ok {
		req.Reply(false, nil)
		return
	}
	rl.l.Close()
	req.Reply(true, nil)
}

// closeAll closes every remote listener and waits for the bridges.
func (s *Server) closeAll() {
	s.mu.Lock()
	for k, rl := range s.listeners {
		rl.l.Close()
		delete(s.listeners, k)
	}
	s.mu.Unlock()
}

// Wait blocks until every bridge this server started has ended.
func (s *Server) Wait() { s.wg.Wait() }
