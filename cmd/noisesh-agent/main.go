// Command noisesh-agent holds decrypted identity keys in memory and performs
// the static key operations of handshakes over a unix socket in
// $XDG_RUNTIME_DIR/noisesh (PLAN section 5, D4). It never forwards and never
// writes a private key onto the socket.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/internal/cli"
)

const (
	name  = "noisesh-agent"
	short = "identity key agent for noisesh"
	long  = `noisesh-agent decrypts identity key files and answers DH and decapsulation
requests from noisesh with session binding on every request. There is no
agent forwarding.

Run with no subcommand it starts the agent in the background, as ssh-agent
does, and prints shell commands that set NOISESH_AUTH_SOCK and
NOISESH_AGENT_PID:

    eval "$(noisesh-agent)"

-c prints csh commands and -s sh commands (the default unless $SHELL ends
in csh). -D (--foreground) serves in the foreground instead, for a
supervisor; -k stops the agent named by NOISESH_AGENT_PID. A daemonised
agent has no controlling terminal, so --confirm keys need -D on a terminal.
The subcommands manage a running agent.`

	flagForeground = "foreground"
	flagCsh        = "csh"
	flagSh         = "sh"
	flagKill       = "kill"
	// flagReadyFD is the hidden flag a daemonising parent passes its
	// re-executed child: the descriptor to report readiness on.
	flagReadyFD = "ready-fd"
	noReadyFD   = -1
)

// daemonFlags are the root command's own flags.
type daemonFlags struct {
	foreground, csh, sh, kill bool
	readyFD                   int
}

func main() {
	root := cli.NewRoot(name, short, long)
	var f daemonFlags
	root.Flags().BoolVarP(&f.foreground, flagForeground, "D", false, "serve in the foreground (for a supervisor) instead of daemonising")
	root.Flags().BoolVarP(&f.csh, flagCsh, "c", false, "print csh commands")
	root.Flags().BoolVarP(&f.sh, flagSh, "s", false, "print sh commands")
	root.Flags().BoolVarP(&f.kill, flagKill, "k", false, "stop the agent named by "+agent.EnvAgentPID)
	root.Flags().IntVar(&f.readyFD, flagReadyFD, noReadyFD, "")
	root.Flags().MarkHidden(flagReadyFD)
	root.Args = cobra.NoArgs
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		shell, err := pickShell(f.csh, f.sh, os.Getenv("SHELL"))
		if err != nil {
			return err
		}
		switch {
		case f.kill:
			return runKill(cmd.OutOrStdout(), shell)
		case f.foreground:
			return runForeground(cmd, shell, f.readyFD)
		}
		return runDaemonise(cmd.OutOrStdout(), shell)
	}
	root.AddCommand(addCmd(), listCmd(), removeCmd(), removeAllCmd(), lockCmd(), unlockCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}

// runForeground listens on the agent socket and serves until a signal.
// With a ready descriptor (the daemonising parent's) it reports the
// outcome of Listen there; otherwise it prints the shell commands itself.
func runForeground(cmd *cobra.Command, shell shellKind, readyFD int) error {
	var ready *os.File
	if readyFD != noReadyFD {
		ready = os.NewFile(uintptr(readyFD), flagReadyFD)
		if ready == nil {
			return errors.New("bad --" + flagReadyFD)
		}
	}
	return serve(func(srv *agent.Server, err error) {
		switch {
		case ready != nil:
			reportReady(ready, err)
		case err == nil:
			writeEnv(cmd.OutOrStdout(), shell, srv.Path(), os.Getpid())
		}
	})
}

// stopSignals end a serving agent through Serve's cleanup, which unlinks
// the socket and then removes and releases the lock file.
var stopSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

// serve catches stopSignals, then listens, announces the outcome (the
// ready report or the printed commands, which publish the pid) and serves
// until one of them arrives. The handler goes in first: a signal sent the
// moment the pid is known, before Serve runs, must still end the agent
// through Serve's cleanup rather than by the default action, which would
// leave the socket and the lock file behind.
func serve(announce func(*agent.Server, error)) error {
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	srv, err := listen()
	announce(srv, err)
	if err != nil {
		return err
	}
	return srv.Serve(ctx)
}

// listen binds the agent socket.
func listen() (*agent.Server, error) {
	path, err := agent.SocketPath()
	if err != nil {
		return nil, err
	}
	return agent.Listen(path, agent.NewStore(agent.TerminalConfirmer()), logger())
}

// dial connects to a running agent for the management subcommands.
func dial() (*agent.Client, error) {
	path, err := agent.SocketPath()
	if err != nil {
		return nil, err
	}
	return agent.Dial(path)
}
