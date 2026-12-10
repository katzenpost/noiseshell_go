//go:build !pigeonhole

package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/transport"
)

// pigeonholeCommand says how to get the experimental transport.
func pigeonholeCommand(*string) *cobra.Command {
	return &cobra.Command{
		Use:                "pigeonhole",
		Short:              "the experimental pigeonhole transport (not in this build)",
		DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return fmt.Errorf("%s was built without the experimental pigeonhole transport; rebuild with -tags %s", name, transport.TagPigeonhole)
		},
	}
}

// startupNotes: none without the transport.
func startupNotes(*config.Server) []string { return nil }
