package privsep

import (
	"context"
	"log/slog"
	"sync"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/conn"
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
	Log       *slog.Logger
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
