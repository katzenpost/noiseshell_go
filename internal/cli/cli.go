// Package cli holds what the four cobra roots share: the version flag, the
// hidden completion command and quiet error handling. Each binary prints
// its own errors as "<name>: <error>" and chooses its exit status.
package cli

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/version"
)

// ErrNotImplemented is returned by every command that a later phase
// implements.
var ErrNotImplemented = errors.New("not implemented in this phase")

// ExitFailure is the generic failure status for noiseshd, noisesh-agent and
// noisesh-keygen; noisesh uses sshcompat.ExitConnectionError instead.
const ExitFailure = 1

// NewRoot returns a root command with --version, a hidden completion
// subcommand (bash, zsh, fish, powershell via cobra) and errors left to the
// caller to print.
func NewRoot(use, short, long string) *cobra.Command {
	root := &cobra.Command{
		Use:           use,
		Short:         short,
		Long:          long,
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.HiddenDefaultCmd = true
	return root
}

// Stub returns a RunE that fails with ErrNotImplemented.
func Stub(*cobra.Command, []string) error {
	return ErrNotImplemented
}
