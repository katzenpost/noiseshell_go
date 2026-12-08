package main

import (
	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/cli"
)

func protocolCommand() *cobra.Command {
	p := &cobra.Command{Use: "protocol", Short: "protocol instance files"}
	p.AddCommand(
		&cobra.Command{Use: "show <file>", Short: "print a protocol file's canonical Noise string", Args: cobra.ExactArgs(1), RunE: cli.Stub},
		&cobra.Command{Use: "import <string> <file>", Short: "write a protocol file from a canonical Noise string", Args: cobra.ExactArgs(2), RunE: cli.Stub},
		&cobra.Command{Use: "new <file>", Short: "write a protocol file from kind, scheme, cipher and hash", Args: cobra.ExactArgs(1), RunE: cli.Stub},
	)
	return p
}
