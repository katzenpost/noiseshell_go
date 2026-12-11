package privsep

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/forward"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/privsep/relay"
	"github.com/katzenpost/noiseshell_go/transport"
)

// SessionParams are the non-secret settings the broker passes a session
// role on its command line (the cipher material comes separately, from the
// transport over the socketpair).
type SessionParams struct {
	User, Home, Shell string
	AcceptEnv         []string
	// FileRoot is the resolved file-mode root (config.File.RootFor); File
	// the rest of the [file] table.
	FileRoot string
	File     FilePolicy
	// Forwarding is the [forwarding] policy.
	Forwarding forward.Policy
}

// runSession is the session role: it runs as the target user, receives the
// cipher material and the relay from the transport over its socketpair,
// reconstructs the multiplexer and runs the session channels (PLAN section
// 4). It is not sandboxed: it runs the user's own programs.
func RunSession(ctx context.Context, p SessionParams, log *slog.Logger) error {
	// Descriptors inherited across exec are not close-on-exec: without
	// this the log descriptor and the socketpair reach every program the
	// user runs (a daemonising one, such as a zellij or tmux server, then
	// holds the server's log pipe open after noiseshd exits).
	for _, fd := range []int{extraFileBase + fdSessionLog, extraFileBase + fdSessionPair} {
		unix.CloseOnExec(fd)
	}
	pairFile := os.NewFile(uintptr(extraFileBase+fdSessionPair), "session-pair")
	if pairFile == nil {
		return fmt.Errorf("privsep: session role started without its socketpair")
	}
	h, err := readHandoff(pairFile)
	if err != nil {
		return fmt.Errorf("privsep: session handoff: %w", err)
	}
	sess, err := noise.Import(&h.Material)
	h.Material.Zero()
	if err != nil {
		return err
	}
	clientKey := append([]byte(nil), sess.PeerStatic...)
	vconn := relay.Conn(pairFile, transport.Caps{RTTHint: time.Duration(h.RTTHint)}, h.Framed)
	srv, err := conn.NewServer(vconn, sess, p.User, clientKey)
	if err != nil {
		return err
	}
	accept := func(name string) bool {
		for _, n := range p.AcceptEnv {
			if n == name {
				return true
			}
		}
		return false
	}
	s := &Session{User: p.User, Home: p.Home, Shell: p.Shell, AcceptEnv: accept, FileRoot: p.FileRoot, File: p.File, Forwarding: p.Forwarding, Log: log}
	// Once the connection is established, its end (the relay closing, the
	// client hanging up) is the normal lifecycle, not an error to print.
	if err := s.Run(ctx, srv); err != nil {
		log.Debug("session connection ended", "err", err)
	}
	return nil
}
