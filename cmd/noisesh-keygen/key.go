package main

import (
	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/keyfile"
)

const (
	flagScheme    = "scheme"
	flagComment   = "comment"
	flagKDFMemory = "kdf-memory"
	flagKDFTime   = "kdf-time"
)

func keyCommand() *cobra.Command {
	key := &cobra.Command{Use: "key", Short: "identity and host key files"}

	newCmd := &cobra.Command{
		Use:   "new <file>",
		Short: "generate a key pair for an hpqc KEM or NIKE scheme",
		Args:  cobra.ExactArgs(1),
		RunE:  cli.Stub,
	}
	newCmd.Flags().String(flagScheme, "", "hpqc scheme name (see noisesh-keygen protocol show)")
	newCmd.Flags().String(flagComment, "", "comment stored in the key file")
	newCmd.Flags().Int(flagKDFMemory, keyfile.DefaultArgon2MemoryKiB, "Argon2id memory in KiB")
	newCmd.Flags().Int(flagKDFTime, keyfile.DefaultArgon2Time, "Argon2id passes")

	key.AddCommand(newCmd,
		&cobra.Command{Use: "pub <file>", Short: "print the public key in hpqc PEM", Args: cobra.ExactArgs(1), RunE: cli.Stub},
		&cobra.Command{Use: "passwd <file>", Short: "change the passphrase of a key file", Args: cobra.ExactArgs(1), RunE: cli.Stub},
		&cobra.Command{Use: "fingerprint <file>", Short: "print a key's fingerprint", Args: cobra.ExactArgs(1), RunE: cli.Stub},
	)
	return key
}
