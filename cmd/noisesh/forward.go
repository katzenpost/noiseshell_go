package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/forward"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/sshcompat"
)

// forwards is the parsed -L, -R and -D set of one invocation.
type forwards struct {
	local, dynamic, remote []forward.Spec
}

func (f *forwards) any() bool { return len(f.local)+len(f.dynamic)+len(f.remote) > 0 }

// parseForwards parses the forwarding flags; a bad one is a usage error.
func parseForwards(inv *sshcompat.Invocation) (*forwards, error) {
	f := &forwards{}
	for _, s := range inv.LocalForwards {
		sp, err := forward.ParseLocal(s)
		if err != nil {
			return nil, fmt.Errorf("%w: -L %v", sshcompat.ErrUsage, err)
		}
		f.local = append(f.local, sp)
	}
	for _, s := range inv.RemoteForwards {
		sp, err := forward.ParseLocal(s)
		if err != nil {
			return nil, fmt.Errorf("%w: -R %v", sshcompat.ErrUsage, err)
		}
		f.remote = append(f.remote, sp)
	}
	for _, s := range inv.DynamicForwards {
		sp, err := forward.ParseDynamic(s)
		if err != nil {
			return nil, fmt.Errorf("%w: -D %v", sshcompat.ErrUsage, err)
		}
		f.dynamic = append(f.dynamic, sp)
	}
	return f, nil
}

// start runs the forwards on m: local and dynamic listeners in their own
// goroutines, remote forwards requested now (a refusal is fatal, as ssh's
// ExitOnForwardFailure would be), with an accept loop for the server's
// forwarded_tcp opens. It returns once the listeners are bound and the
// remote forwards acknowledged; the forwards run until ctx ends.
func (f *forwards) start(ctx context.Context, m mux.Mux, log *slog.Logger, report func(string)) error {
	var wg sync.WaitGroup
	for _, sp := range f.local {
		sp := sp
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := forward.Local(ctx, m, sp, log); err != nil {
				log.Warn("local forward ended", "bind", sp.BindAddr, "port", sp.BindPort, "err", err)
			}
		}()
	}
	for _, sp := range f.dynamic {
		sp := sp
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := forward.Dynamic(ctx, m, sp, log); err != nil {
				log.Warn("dynamic forward ended", "bind", sp.BindAddr, "port", sp.BindPort, "err", err)
			}
		}()
	}
	if len(f.remote) > 0 {
		table := forward.NewForwards()
		for _, sp := range f.remote {
			port, err := forward.Remote(ctx, m, sp)
			if err != nil {
				return err
			}
			table.Add(sp.BindAddr, port, sp)
			if sp.BindPort == 0 && report != nil {
				report(fmt.Sprintf(msgAllocatedPort, port))
			}
		}
		go acceptForwarded(ctx, m, table, log)
	}
	return nil
}

// acceptForwarded serves the server's channel opens on the client: only
// forwarded_tcp is expected.
func acceptForwarded(ctx context.Context, m mux.Mux, table *forward.Forwards, log *slog.Logger) {
	for {
		in, err := m.Accept(ctx)
		if err != nil {
			return
		}
		if in.Type() != channel.TypeForwardedTCP {
			in.Reject(mux.OpenErrUnknownType, "unexpected channel type "+in.Type())
			continue
		}
		if err := table.Open(in); err != nil {
			log.Debug("forwarded_tcp", "err", err)
		}
	}
}
