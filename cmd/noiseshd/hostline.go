package main

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/privsep"
)

// hostLineCommand prints every listener's host line from the config and
// host key, without starting the server: the line is too long for syslog
// with large KEMs, so operators pipe this into noisesh-keygen host add -.
func hostLineCommand() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "host-line",
		Short: "print the host line of every listener, for noisesh-keygen host add",
		Long: `host-line prints one host line per listener address a client can dial,
read from the config, its protocol files and the host key's public header.
Pipe it to a client: noiseshd host-line | noisesh-keygen host add - --name pq`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadServer(configPath)
			if err != nil {
				return err
			}
			lines, err := privsep.ConfigHostLines(cfg)
			if err != nil {
				return err
			}
			for _, l := range lines {
				fmt.Fprintln(cmd.OutOrStdout(), l)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, flagConfig, filepath.Join(config.SystemConfigDir, config.ServerConfigFile), "server configuration file")
	return cmd
}
