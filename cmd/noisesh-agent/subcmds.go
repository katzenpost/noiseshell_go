package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

const (
	flagHost     = "host"
	flagConfirm  = "confirm"
	flagLifetime = "lifetime"
	flagVerbose  = "verbose"
)

func logger() *slog.Logger {
	level := slog.LevelInfo
	for _, a := range os.Args {
		if a == "-v" || a == "--verbose" {
			level = slog.LevelDebug
		}
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func addCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add <keyfile>",
		Short: "decrypt a key file and add it to the agent",
		Args:  cobra.ExactArgs(1),
	}
	hosts := cmd.Flags().StringArray(flagHost, nil, "limit the key to this destination (host:port or protocol string); repeatable")
	confirm := cmd.Flags().Bool(flagConfirm, false, "prompt on the agent's terminal before each use")
	lifetime := cmd.Flags().Duration(flagLifetime, 0, "remove the key this long after adding it (whole seconds, 1s or more; 0 keeps it)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		secs, err := lifetimeSeconds(*lifetime)
		if err != nil {
			return err
		}
		k, err := loadAndDecrypt(args[0])
		if k != nil {
			defer util.ExplicitBzero(k.Private) // after it is sent
			onDecrypted(k)
		}
		if err != nil {
			return err
		}
		c, err := dial()
		if err != nil {
			return err
		}
		defer c.Close()
		cons := agent.Constraints{Hosts: *hosts, Confirm: *confirm, LifetimeSeconds: secs}
		if err := c.Add(k.Kind, k.Scheme, k.Comment, k.Private, cons); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "added %s %s\n", keyfile.Fingerprint(k.Scheme, k.Public), k.Scheme)
		return nil
	}
	return cmd
}

func listCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list the agent's identities",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := dial()
			if err != nil {
				return err
			}
			defer c.Close()
			ids, err := c.List()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if len(ids) == 0 {
				fmt.Fprintln(w, "the agent has no identities")
				return nil
			}
			for _, id := range ids {
				line := id.Fingerprint + " " + id.Scheme
				if id.Comment != "" {
					line += " " + id.Comment
				}
				fmt.Fprintln(w, line)
			}
			return nil
		},
	}
}

func removeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <fingerprint|keyfile>",
		Short: "remove one identity by fingerprint or key file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fp := args[0]
			if f, err := keyfile.Load(args[0]); err == nil {
				fp = f.Fingerprint()
			} else if pub, err := parsePublic(args[0]); err == nil {
				fp = keyfile.Fingerprint(pub.Scheme, pub.Public)
			}
			c, err := dial()
			if err != nil {
				return err
			}
			defer c.Close()
			return c.Remove(fp)
		},
	}
}

func removeAllCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove-all",
		Short: "remove every identity",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := dial()
			if err != nil {
				return err
			}
			defer c.Close()
			return c.RemoveAll()
		},
	}
}

func lockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "lock the agent with a passphrase",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := readPass("Lock passphrase: ")
			defer util.ExplicitBzero(p)
			if err != nil {
				return err
			}
			c, err := dial()
			if err != nil {
				return err
			}
			defer c.Close()
			return c.Lock(p)
		},
	}
}

func unlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unlock",
		Short: "unlock the agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := readPass("Unlock passphrase: ")
			defer util.ExplicitBzero(p)
			if err != nil {
				return err
			}
			c, err := dial()
			if err != nil {
				return err
			}
			defer c.Close()
			return c.Unlock(p)
		},
	}
}

// parsePublic reads a public key file for its fingerprint, which is the
// same whichever kind an ambiguous scheme name (x25519) is read as.
func parsePublic(path string) (*keyfile.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pubs, err := keyfile.ParsePublicPEMAnyKind(b)
	if err != nil {
		return nil, err
	}
	return pubs[0], nil
}
