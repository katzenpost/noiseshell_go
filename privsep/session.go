package privsep

import (
	"context"
	"log/slog"
	"os"
	"sync"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/filemode"
	"github.com/katzenpost/noiseshell_go/forward"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/session"
)

// Session is the session role: everything from the channel layer up for
// one authenticated connection, running as the user. In phase 3 it is the
// per-connection process spawned as that uid.
type Session struct {
	// User, Home and Shell describe the account.
	User, Home, Shell string
	// AcceptEnv is the env request allowlist.
	AcceptEnv func(name string) bool
	// File is the file-mode policy; FileRoot the resolved root directory
	// (config.File.RootFor), opened as the user when a file channel is
	// opened. An empty FileRoot refuses file channels.
	FileRoot string
	File     FilePolicy
	// Forwarding is the [forwarding] policy.
	Forwarding forward.Policy
	Log        *slog.Logger
}

// FilePolicy is the [file] table minus the root: what the session role
// hands filemode.Serve.
type FilePolicy struct {
	ReadOnly    bool
	Allow, Deny []string
}

// Run serves channel opens until the connection ends. It returns the
// connection's closing error (nil for a clean close).
func (s *Session) Run(ctx context.Context, srv *conn.Server) error {
	defer srv.Close()
	reg := channel.DefaultRegistry()
	var wg sync.WaitGroup
	reg[channel.TypeSession] = channel.OpenerFunc(func(in mux.Incoming) error {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := session.Serve(ctx, in, session.ServerOptions{
				User: s.User, Home: s.Home, Shell: s.Shell, AcceptEnv: s.AcceptEnv, Log: s.Log,
			})
			if err != nil && s.Log != nil {
				s.Log.Debug("session ended", "err", err)
			}
		}()
		return nil
	})
	reg[channel.TypeFile] = channel.OpenerFunc(func(in mux.Incoming) error {
		return s.serveFile(ctx, in, &wg)
	})
	// Port forwarding runs here, as the user: direct_tcp opens connect
	// outward with the user's authority, tcpip_forward listens on the
	// user's behalf (PLAN 3.3, phase 4b).
	fw := forward.NewServer(s.Forwarding, s.Log)
	reg[channel.TypeDirectTCP] = channel.OpenerFunc(fw.OpenDirect)
	wg.Add(1)
	go func() {
		defer wg.Done()
		fw.ServeGlobals(ctx, srv.Mux)
	}()
	var err error
	for {
		in, aerr := srv.Mux.Accept(ctx)
		if aerr != nil {
			err = aerr
			break
		}
		if serr := reg.Serve(in); serr != nil && s.Log != nil {
			s.Log.Debug("channel refused", "type", in.Type(), "err", serr)
		}
	}
	wg.Wait()
	if ctx.Err() != nil || err == mux.ErrClosed {
		return nil
	}
	return err
}

// serveFile opens the permitted root as the user and runs one file
// channel on it (PLAN section 3.4). It is a separate type from the
// session so it could become its own process later; today it runs in the
// session role, which already has only the user's authority.
func (s *Session) serveFile(ctx context.Context, in mux.Incoming, wg *sync.WaitGroup) error {
	if s.FileRoot == "" {
		return in.Reject(mux.OpenErrRefused, rejectNoFileRoot)
	}
	root, err := os.Open(s.FileRoot)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("file root", "path", s.FileRoot, "err", err)
		}
		return in.Reject(mux.OpenErrRefused, rejectNoFileRoot)
	}
	ch, err := in.Accept()
	if err != nil {
		root.Close()
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer root.Close()
		err := filemode.Serve(ctx, ch, filemode.Options{Root: root, ReadOnly: s.File.ReadOnly, Allow: s.File.Allow, Deny: s.File.Deny, Log: s.Log})
		if err != nil && s.Log != nil {
			s.Log.Debug("file channel ended", "err", err)
		}
	}()
	return nil
}

// forwardingPolicy is the [forwarding] table with its defaults filled in.
func forwardingPolicy(cfg *config.Server) forward.Policy {
	l, r, g := cfg.Forwarding.Resolved()
	return forward.Policy{AllowLocal: l, AllowRemote: r, GatewayPorts: g}
}
