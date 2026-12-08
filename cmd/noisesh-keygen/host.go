package main

import (
	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/cli"
)

func hostCommand() *cobra.Command {
	h := &cobra.Command{Use: "host", Short: "known hosts"}
	h.AddCommand(&cobra.Command{
		Use:   "add <noisesh://host:port/#proto=...&key=...>",
		Short: "record a server's host line as a known-hosts entry and protocol file",
		Args:  cobra.ExactArgs(1),
		RunE:  cli.Stub,
	})
	return h
}
