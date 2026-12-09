// Command noisesh-keygen manages key files, protocol instance files and
// known-host entries (PLAN sections 6 and 7). Phase 0: subcommand skeleton.
package main

import (
	"fmt"
	"os"

	"github.com/katzenpost/noiseshell_go/internal/cli"
)

const (
	name  = "noisesh-keygen"
	short = "create keys, protocol files and host entries for noisesh"
	long  = `noisesh-keygen creates and inspects identity key files (Argon2id-protected
PEM), turns protocol TOML tables into their canonical Noise protocol string
and back, and records a server's host line as a known-hosts entry plus a
protocol file.`
)

func main() {
	root := cli.NewRoot(name, short, long)
	root.AddCommand(keyCommand(), protocolCommand(), hostCommand())
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}
