// Command noiseshd is the server. One binary re-execs itself with a hidden
// --role flag for each privilege-separated child (PLAN section 4, D3); the
// role dispatch is the switch in this file so that splitting into separate
// binaries later is a build change, not a design change. Phase 0: parses
// and validates the config, then stops.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/config"
	"github.com/katzenpost/noiseshell_go/internal/privsep"
)

const (
	name  = "noiseshd"
	short = "noisesh server with sshd-style privilege separation"
	long  = `noiseshd listens on the transports and protocol instances named in its
config file and spawns one sandboxed child per role: key, transport and one
session per connection. It refuses to start without an explicit listen
address.`
	flagConfig = "config"
)

func main() {
	root := cli.NewRoot(name, short, long)
	var configPath, role string
	root.Flags().StringVar(&configPath, flagConfig, filepath.Join(config.SystemConfigDir, config.ServerConfigFile), "server configuration file")
	root.Flags().StringVar(&role, privsep.RoleFlag, "", "child role (internal)")
	if err := root.Flags().MarkHidden(privsep.RoleFlag); err != nil {
		panic(err)
	}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return dispatch(role, configPath)
	}
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}

// dispatch is the one switch that maps a role to its process body.
func dispatch(role, configPath string) error {
	switch role {
	case "":
		return parent(configPath)
	case privsep.RoleKey:
		return cli.ErrNotImplemented
	case privsep.RoleTransport:
		return cli.ErrNotImplemented
	case privsep.RoleSession:
		return cli.ErrNotImplemented
	}
	return fmt.Errorf("unknown --%s %q; valid: %s", privsep.RoleFlag, role, strings.Join(privsep.Roles, ", "))
}

// parent is the root process: it parses the config and, from phase 2 on,
// opens the sockets and spawns the roles.
func parent(configPath string) error {
	if _, err := config.LoadServer(configPath); err != nil {
		return err
	}
	return cli.ErrNotImplemented
}
