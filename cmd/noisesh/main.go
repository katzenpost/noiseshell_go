// Command noisesh is the client: an ssh-compatible command line over a
// Noise or PQ Noise handshake (PLAN sections 2 and 5). In phase 0 it parses
// the ssh flag subset and implements -G; connecting is not implemented.
package main

import (
	"fmt"
	"io"
	"os"
	"os/user"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/config"
	"github.com/katzenpost/noiseshell_go/internal/sshcompat"
	"github.com/katzenpost/noiseshell_go/internal/version"
)

const (
	name  = "noisesh"
	use   = "noisesh [-46GNnqsTtVv] [-E log_file] [-F configfile] [-i identity] [-J destination] [-l login_name] [-o option] [-p port] [-W host:port] [user@]host [command ...]"
	short = "remote shell over a Noise or PQ Noise handshake, ssh-compatible flags"
	long  = `noisesh connects to a noiseshd and runs a shell or a command, with the ssh(1)
flag subset that rsync, git, scp and sftp rely on. Flags are getopt-style:
clustered (-vvT), values attached (-p2222) or detached (-p 2222), parsing
stops at the destination and everything after it is the remote command.

Phase 0: only -G (print the resolved configuration and exit) and --version
work. Other ssh flags are accepted and ignored with a warning under -v.`
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	root := cli.NewRoot(use, short, long)
	root.DisableFlagParsing = true
	root.Args = cobra.ArbitraryArgs
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.RunE = func(cmd *cobra.Command, args []string) error {
		return client(cmd, args, stdout, stderr)
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return sshcompat.ExitConnectionError
	}
	return 0
}

func client(cmd *cobra.Command, args []string, stdout, stderr io.Writer) error {
	inv, err := sshcompat.Parse(args)
	if err != nil {
		return err
	}
	switch {
	case inv.Version:
		fmt.Fprintf(stdout, "%s version %s\n", name, version.Version)
		return nil
	case inv.Help:
		return cmd.Help()
	}
	if inv.Verbose > 0 {
		for _, f := range inv.Ignored {
			fmt.Fprintf(stderr, "%s: ignoring unsupported ssh option %s\n", name, f)
		}
	}
	if inv.PrintConfig {
		return inv.WriteConfig(stdout, localUser(), config.DefaultPort)
	}
	return cli.ErrNotImplemented
}

func localUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return os.Getenv("USER")
}
