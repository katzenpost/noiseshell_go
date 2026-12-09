// Command noisesh-agent holds decrypted identity keys in memory and performs
// the static key operations of handshakes over a unix socket in
// $XDG_RUNTIME_DIR/noisesh (PLAN section 5, D4). It never forwards and never
// writes a private key onto the socket.
package main

import (
	"context"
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
agent forwarding. Run with no subcommand it is the foreground daemon and
prints its socket path; the subcommands manage a running agent.`
)

func main() {
	root := cli.NewRoot(name, short, long)
	root.RunE = runDaemon // no subcommand: be the daemon
	root.AddCommand(addCmd(), listCmd(), removeCmd(), removeAllCmd(), lockCmd(), unlockCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}

// runDaemon listens on the agent socket and serves until a signal.
func runDaemon(cmd *cobra.Command, _ []string) error {
	path, err := agent.SocketPath()
	if err != nil {
		return err
	}
	store := agent.NewStore(agent.TerminalConfirmer())
	srv, err := agent.Listen(path, store, logger())
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "%s=%s; export %s;\n", agent.EnvAuthSock, srv.Path(), agent.EnvAuthSock)
	fmt.Fprintf(w, "noisesh-agent listening on %s\n", srv.Path())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx)
}

// dial connects to a running agent for the management subcommands.
func dial() (*agent.Client, error) {
	path, err := agent.SocketPath()
	if err != nil {
		return nil, err
	}
	return agent.Dial(path)
}
