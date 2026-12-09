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
	// Catch the stop signals before anyone can learn the pid (the ready
	// report, the printed commands): one arriving before Serve still ends
	// the agent through Serve's cleanup instead of killing it with its
	// socket and lock file left behind.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	srv, err := listen()
	if ready != nil {
		reportReady(ready, err)
	}
	if err != nil {
		return err
	}
	if ready == nil {
		writeEnv(cmd.OutOrStdout(), shell, srv.Path(), os.Getpid())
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
