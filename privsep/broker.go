package privsep

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

// Broker is noiseshd's own role: it parses the config, opens the key and
// the sockets, answers authorization questions and hands connections to
// the Transport and Session roles. In phase 3 it is the only privileged
// process and spawns the others.
type Broker struct {
	Config   *config.Server
	Registry transport.Registry
	Key      *Key
	Log      *slog.Logger

	// user is the account sessions run as: the server's own.
	user *user.User
	// authorizedPath is that user's authorized.toml.
	authorizedPath string
	// shellLookup resolves the account's login shell; nil is the system's.
	shellLookup shellLookup
	protocols   map[string]protocol.Instance
	endpoints   []*Endpoint
}

// Endpoint is one open listener.
type Endpoint struct {
	Listener transport.Listener
	Config   config.Listener
	Protocol protocol.Instance
	// Addr is the listener's actual address (ports resolved).
	Addr string
}

// ErrSchemeMismatch is a listener whose protocol needs a key of another
// scheme than the host key.
var ErrSchemeMismatch = errors.New("privsep: host key scheme does not match the listener's protocol")

// NewBroker loads the host key and the protocol file of every listener.
func NewBroker(cfg *config.Server, reg transport.Registry, log *slog.Logger) (*Broker, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	key, err := LoadKey(cfg.HostKey)
	if err != nil {
		return nil, err
	}
	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("privsep: current user: %w", err)
	}
	cdir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	b := &Broker{
		Config:         cfg,
		Registry:       reg,
		Key:            key,
		Log:            log,
		user:           u,
		authorizedPath: filepath.Join(cdir, config.AuthorizedFile),
		protocols:      map[string]protocol.Instance{},
	}
	for _, l := range cfg.Listeners {
		if _, ok := b.protocols[l.Protocol]; ok {
			continue
		}
		p, err := config.LoadProtocolFile(l.Protocol)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(p.Protocol.Scheme(), key.Scheme()) {
			return nil, fmt.Errorf("%w: key is %s, protocol %q needs %s", ErrSchemeMismatch, key.Scheme(), l.Protocol, p.Protocol.Scheme())
		}
		b.protocols[l.Protocol] = p.Protocol
	}
	return b, nil
}

// User is the account sessions run as.
func (b *Broker) User() string { return b.user.Username }

// Authorize implements conn.Authorizer for the Transport role: the only
// account served is the server's own, and its authorized.toml decides.
func (b *Broker) Authorize(user, scheme string, key []byte) error {
	a := &conn.FileAuthorizer{User: b.user.Username, Path: b.authorizedPath, UID: os.Getuid()}
	return a.Authorize(user, scheme, key)
}

// Listen opens every [[listener]].
func (b *Broker) Listen(ctx context.Context) ([]*Endpoint, error) {
	for _, lc := range b.Config.Listeners {
		name := lc.Transport
		if name == "" {
			name = transport.DefaultName
		}
		ctor, err := b.Registry.Lookup(name)
		if err != nil {
			b.closeAll()
			return nil, err
		}
		tr, err := ctor(transport.Options{Daemon: lc.Daemon, StateDir: lc.StateDir, IdleTimeout: time.Duration(lc.IdleTimeout)})
		if err != nil {
			b.closeAll()
			return nil, err
		}
		l, err := tr.Listen(ctx, lc.Listen)
		if err != nil {
			b.closeAll()
			return nil, fmt.Errorf("privsep: listen %s %s: %w", name, lc.Listen, err)
		}
		lc.Transport = name
		b.endpoints = append(b.endpoints, &Endpoint{Listener: l, Config: lc, Protocol: b.protocols[lc.Protocol], Addr: l.Addr()})
	}
	return b.endpoints, nil
}

func (b *Broker) closeAll() {
	for _, e := range b.endpoints {
		e.Listener.Close()
	}
	b.endpoints = nil
}

// HostLines are the URLs an operator publishes for this endpoint (PLAN
// section 6): one per address a client can dial when it listens on a
// wildcard address, none for a unix socket.
func (b *Broker) HostLines(e *Endpoint) []string {
	s, _ := e.Protocol.String()
	return systemHostLines(e.Addr, s, b.Key.Public())
}

// Serve accepts on every endpoint until ctx ends, running Transport and
// Session for each connection.
func (b *Broker) Serve(ctx context.Context) error {
	var wg sync.WaitGroup
	var conns sync.WaitGroup
	for _, e := range b.endpoints {
		wg.Add(1)
		go func(e *Endpoint) {
			defer wg.Done()
			b.acceptLoop(ctx, e, &conns)
		}(e)
	}
	<-ctx.Done()
	b.closeAll()
	wg.Wait()
	done := make(chan struct{})
	go func() { conns.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(ShutdownGrace):
	}
	return nil
}

// session is the Session role every connection runs: the server's own
// account, with its login shell from the user database.
func (b *Broker) session() *Session {
	return &Session{
		User: b.user.Username, Home: b.user.HomeDir, Shell: accountShell(b.shellLookup, b.user.Username, b.Log),
		AcceptEnv: b.Config.EnvAccepted, Log: b.Log,
		FileRoot:   b.Config.File.RootFor(b.user.HomeDir),
		File:       FilePolicy{ReadOnly: b.Config.File.ReadOnly, Allow: b.Config.File.Allow, Deny: b.Config.File.Deny},
		Forwarding: forwardingPolicy(b.Config),
	}
}

func (b *Broker) acceptLoop(ctx context.Context, e *Endpoint, conns *sync.WaitGroup) {
	tr := &Transport{Protocol: e.Protocol, Key: b.Key, Authorizer: b, Log: b.Log}
	sess := b.session()
	for {
		c, err := e.Listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.Log.Warn("accept", "listener", e.Addr, "err", err)
			select {
			case <-time.After(AcceptRetryDelay):
				continue
			case <-ctx.Done():
				return
			}
		}
		conns.Add(1)
		go func() {
			defer conns.Done()
			b.Log.Debug("connection", "listener", e.Addr, "remote", c.RemoteAddr())
			srv, err := tr.Handle(ctx, c)
			if err != nil {
				b.Log.Info("handshake failed", "remote", c.RemoteAddr(), "err", err)
				return
			}
			if err := sess.Run(ctx, srv); err != nil {
				b.Log.Debug("connection ended", "remote", c.RemoteAddr(), "err", err)
			}
		}()
	}
}
