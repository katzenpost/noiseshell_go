package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	fpvisual "github.com/katzenpost/noiseshell_go/fingerprint"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

// fingerprintCommand prints the host key's identicon, fingerprint and
// words: what noisesh shows a user the first time it meets this server, so
// they can compare.
func fingerprintCommand() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "fingerprint",
		Short: "print the host key's identicon, fingerprint and words, as noisesh shows them",
		Long: `fingerprint prints the host key's identicon, fingerprint and word phrase.
A client connecting for the first time shows the same and asks whether to
trust the key: compare them, or read the words aloud.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadServer(configPath)
			if err != nil {
				return err
			}
			f, err := keyfile.Load(cfg.HostKey)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			file, _ := out.(*os.File)
			s, err := fpvisual.Show(f.Fingerprint(), f.Scheme, fpvisual.UseColour(file))
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(out, s)
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, flagConfig, filepath.Join(config.SystemConfigDir, config.ServerConfigFile), "server configuration file")
	return cmd
}
