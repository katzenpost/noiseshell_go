package privsep

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sync"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/privsep/relay"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

// runTransport is the transport role: it owns the listener sockets, runs
// every Noise handshake (delegating the static key to the key process),
// asks the broker to authorize each client, and relays ciphertext between
// the network and the per-connection socketpair. It opens no file and no
// socket after setup; the sandbox enforces that (PLAN section 4).
func RunTransport(ctx context.Context, log *slog.Logger) error {
	brokerFile := os.NewFile(uintptr(extraFileBase+fdTransportBrokerIPC), "broker-ipc")
	keyFile := os.NewFile(uintptr(extraFileBase+fdTransportKeyIPC), "key-ipc")
	if brokerFile == nil || keyFile == nil {
		return fmt.Errorf("privsep: transport role started without its endowment")
	}
	brokerConn, err := ipc.New(brokerFile)
	if err != nil {
		return err
	}
	keyConn, err := ipc.New(keyFile)
	if err != nil {
		return err
	}
	// Learn the host key identity and the listeners before sandboxing.
	var info KeyInfoReply
	if _, err := keyConn.Request(tKeyInfo, nil, tKeyInfoReply, &info); err != nil {
		return fmt.Errorf("privsep: key info: %w", err)
	}
	backend := staticBackend(&ipcBackend{conn: keyConn, scheme: info.Scheme, public: info.Public}, info.Kind)
	var cfg Config
	if _, err := brokerConn.Expect(tConfig, &cfg); err != nil {
		return fmt.Errorf("privsep: transport config: %w", err)
	}
	t := &transportRole{broker: brokerConn, key: backend, log: log}
	brokerFD, err := brokerConn.RawFD()
	if err != nil {
		return err
	}
	keyFD, err := keyConn.RawFD()
	if err != nil {
		return err
	}
	socks := []uintptr{brokerFD, keyFD}
	datagram := false
	var listeners []transport.Listener
	// The socks entries are bare descriptor numbers: keep their files
	// reachable until the sandbox has limited them, or a GC (the priming
	// below allocates heavily for some schemes) finalizes and closes them.
	var socketFiles []*os.File
	for _, ls := range cfg.Listeners {
		lis, lf, err := t.listen(ctx, ls)
		if err != nil {
			return err
		}
		// A datagram (quic/udp) listener's fd is left unrestricted: a
		// rights-limited or capability-mode fd cannot sendto a client
		// address (see the sandbox package). A stream listener's fd is
		// confined like the IPC sockets.
		switch {
		case ls.Framed:
			datagram = true
		case lf != nil:
			socks = append(socks, lf.Fd())
			socketFiles = append(socketFiles, lf)
		}
		listeners = append(listeners, lis)
	}
	for _, ls := range cfg.Listeners {
		if err := primeScheme(ls.Protocol, info.Public); err != nil {
			return err
		}
	}
	st, err := applyTransportSandbox(socks, datagram, log)
	runtime.KeepAlive(socketFiles)
	if err != nil {
		return err
	}
	// The report is the first message to the broker, which permits no
	// authorization before it; accepting starts only after it, so no
	// client reaches an unconfined or unreported transport.
	if err := brokerConn.Send(tSandboxStatus, statusOf(RoleTransport, st)); err != nil {
		return fmt.Errorf("privsep: sandbox status: %w", err)
	}
	for i, lis := range listeners {
		go t.accept(ctx, lis, cfg.Listeners[i])
	}
	<-ctx.Done()
	return nil
}

// staticBackend wraps the IPC backend as the agent interface the kind needs.
func staticBackend(b *ipcBackend, kind string) noise.StaticKey {
	if kind == keyfile.KindKEM {
		return kemIPCBackend{b}
	}
	return nikeIPCBackend{b}
}

type transportRole struct {
	broker *ipc.Conn
	key    noise.StaticKey
	log    *slog.Logger
	authMu sync.Mutex // the broker link carries one authorization at a time
}

// listen reconstructs one listener on its inherited socket.
func (t *transportRole) listen(ctx context.Context, ls ListenerSpec) (transport.Listener, *os.File, error) {
	ctor, err := all.Registry().Lookup(ls.Transport)
	if err != nil {
		return nil, nil, err
	}
	tr, err := ctor(transport.Options{Daemon: ls.Daemon, StateDir: ls.StateDir, IdleTimeout: ls.IdleTimeout})
	if err != nil {
		return nil, nil, err
	}
	if ls.FD == NoFD {
		// No socket to inherit: the transport listens itself, now, before
		// the sandbox (the thin client dials kpclientd here).
		lis, err := tr.Listen(ctx, ls.Listen)
		if err != nil {
			return nil, nil, err
		}
		t.log.Info("listening", "transport", ls.Transport, "address", lis.Addr())
		return lis, nil, nil
	}
	f := os.NewFile(uintptr(ls.FD), "listener")
	if f == nil {
		return nil, nil, fmt.Errorf("privsep: listener fd %d not inherited", ls.FD)
	}
	// ListenFile dups the socket; keep our own copy for the sandbox rights.
	keep, err := dup(f)
	if err != nil {
		return nil, nil, err
	}
	lis, err := tr.ListenFile(f)
	if err != nil {
		keep.Close()
		return nil, nil, err
	}
	return lis, keep, nil
}

func (t *transportRole) accept(ctx context.Context, lis transport.Listener, ls ListenerSpec) {
	t.log.Debug("accept loop", "transport", ls.Transport)
	for {
		c, err := lis.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			t.log.Warn("accept", "err", err)
			continue
		}
		t.log.Debug("accepted", "remote", c.RemoteAddr())
		go t.handle(ctx, c, ls)
	}
}

// handle runs one connection: handshake, authorize, hand off, relay.
func (t *transportRole) handle(ctx context.Context, c transport.Conn, ls ListenerSpec) {
	t.log.Debug("handshake start", "remote", c.RemoteAddr())
	p, err := conn.AcceptHandshake(ctx, c, conn.AcceptOptions{Protocol: ls.Protocol, Static: t.key, Log: t.log})
	if err != nil {
		t.log.Info("handshake failed", "remote", c.RemoteAddr(), "err", err)
		return
	}
	t.log.Debug("handshake ok", "user", p.User)
	fp := keyfile.Fingerprint(p.Scheme, p.ClientKey)
	transEnd, err := t.authorize(p.User, p.Scheme, p.ClientKey)
	if err != nil {
		t.log.Info("refused", "user", p.User, "key", fp, "remote", c.RemoteAddr())
		p.Refuse()
		return
	}
	t.log.Info("authenticated", "user", p.User, "key", fp, "remote", c.RemoteAddr())
	m, err := p.Session.Export()
	if err != nil {
		transEnd.Close()
		p.Conn.Close()
		p.Session.Reset()
		return
	}
	p.Session.Reset() // the transport keeps no session keys past the hand-off
	h := Handoff{Material: *m, RTTHint: int64(p.Caps.RTTHint), Framed: ls.Framed}
	if err := writeHandoff(transEnd, h); err != nil {
		m.Zero()
		transEnd.Close()
		p.Conn.Close()
		return
	}
	m.Zero()
	relay.Bridge(ctx, p.Conn, transEnd, ls.Framed)
}

// authorize asks the broker and returns the socketpair end to the session,
// or an error when the broker refuses.
func (t *transportRole) authorize(user, scheme string, key []byte) (*os.File, error) {
	t.authMu.Lock()
	defer t.authMu.Unlock()
	t.broker.Send(tAuthorize, Authorize{User: user, Scheme: scheme, Key: key})
	typ, _, fd, err := t.broker.Recv()
	if err != nil {
		return nil, err
	}
	if typ != tAuthorizeOK || fd == nil {
		if fd != nil {
			fd.Close()
		}
		return nil, fmt.Errorf("privsep: broker refused")
	}
	return fd, nil
}

var _ = agent.Backend(nil)
