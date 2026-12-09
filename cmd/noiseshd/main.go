// Command noiseshd is the server. One binary re-execs itself with a hidden
// --role flag for each privilege-separated child (PLAN section 4, D3); the
// role dispatch is the switch in this file so that splitting into separate
// binaries later is a build change, not a design change. Phase 2 runs every
// role in one process with --no-privsep; the four-process form is phase 3.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/privsep"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

const (
	name  = "noiseshd"
	short = "noisesh server with sshd-style privilege separation"
	long  = `noiseshd listens on the transports and protocol instances named in its
config file and spawns one sandboxed child per role: key, transport and one
session per connection. It refuses to start without an explicit listen
address. Phase 2: only --no-privsep (all roles in this process, sessions as
the invoking user) is implemented.`
	flagConfig  = "config"
	flagVerbose = "verbose"
)

// errNeedNoPrivsep is returned until phase 3 implements the role processes.
var errNeedNoPrivsep = errors.New("privilege separation is not implemented in this phase; run with --" + privsep.NoPrivsepFlag)

func main() {
	root := cli.NewRoot(name, short, long)
	var configPath, role string
	var noPrivsep, verbose bool
	root.Flags().StringVar(&configPath, flagConfig, filepath.Join(config.SystemConfigDir, config.ServerConfigFile), "server configuration file")
	root.Flags().BoolVar(&noPrivsep, privsep.NoPrivsepFlag, false, "run every role in this process as the current user (phase 2)")
	root.Flags().BoolVarP(&verbose, flagVerbose, "v", false, "debug logging")
	root.Flags().StringVar(&role, privsep.RoleFlag, "", "child role (internal)")
	if err := root.Flags().MarkHidden(privsep.RoleFlag); err != nil {
		panic(err)
	}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return dispatch(role, configPath, noPrivsep, verbose)
	}
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}

// dispatch is the one switch that maps a role to its process body.
func dispatch(role, configPath string, noPrivsep, verbose bool) error {
	switch role {
	case "":
		return parent(configPath, noPrivsep, verbose)
	case privsep.RoleKey, privsep.RoleTransport, privsep.RoleSession:
		return cli.ErrNotImplemented
	}
	return fmt.Errorf("unknown --%s %q; valid: %s", privsep.RoleFlag, role, strings.Join(privsep.Roles, ", "))
}

// parent is the root process: it parses the config, opens the sockets and
// the key, and serves until SIGINT or SIGTERM.
func parent(configPath string, noPrivsep, verbose bool) error {
	cfg, err := config.LoadServer(configPath)
	if err != nil {
		return err
	}
	if !noPrivsep {
		return errNeedNoPrivsep
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	broker, err := privsep.NewBroker(cfg, all.Registry(), log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	endpoints, err := broker.Listen(ctx)
	if err != nil {
		return err
	}
	for _, e := range endpoints {
		fmt.Fprintf(os.Stderr, "listening: %s %s protocol=%s\n", e.Config.Transport, e.Addr, e.Config.Protocol)
		if line := broker.HostLine(e); line != "" {
			fmt.Fprintf(os.Stderr, "host line: %s\n", line)
		}
	}
	fmt.Fprintf(os.Stderr, "host key: %s %s, sessions run as %s\n", broker.Key.Fingerprint(), broker.Key.Scheme(), broker.User())
	return broker.Serve(ctx)
}
