// Command noisesh-keygen manages key files, protocol instance files and
// known-host entries (PLAN sections 6 and 7).
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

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

// newRoot builds the command tree; tests drive it with SetArgs.
func newRoot() *cobra.Command {
	root := cli.NewRoot(name, short, long)
	root.AddCommand(keyCommand(), protocolCommand(), hostCommand())
	return root
}

func main() {
	if err := newRoot().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}
