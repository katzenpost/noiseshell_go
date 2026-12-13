//go:build pigeonhole

package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/transport/pigeonhole"
)

// The pigeonhole command prints a listener's service id, the address its
// clients dial (docs/spec section 13).
const flagListener = "listener"

var errNoPigeonholeListener = errors.New("no [[listener]] with transport = \"pigeonhole\" (and that listen label) in the config")

func pigeonholeCommand(configPath *string) *cobra.Command {
	ph := &cobra.Command{Use: "pigeonhole", Short: "the experimental pigeonhole transport"}
	var listener string
	id := &cobra.Command{
		Use:   "id",
		Short: "print a pigeonhole listener's address: pigeonhole: and its service id",
		Long: `Prints the address clients put in their [[host]] entry: pigeonhole: and
the service id, the BLAKE2b-256 hash of the service's public key. The key
is generated on first use in the listener's directory under state_dir
(state_dir/<listen label>), where noiseshd also keeps the service's
database; it needs no kpclientd. Once noiseshd runs, the mixnet's service
directories list the service under this id.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lc, err := pigeonholeListener(*configPath, listener)
			if err != nil {
				return err
			}
			id, err := pigeonhole.ServiceID(lc.StateDir, lc.Listen)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), pigeonhole.FormatServiceID(id))
			return nil
		},
	}
	id.Flags().StringVar(configPath, flagConfig, *configPath, "server configuration file")
	id.Flags().StringVar(&listener, flagListener, "", "the pigeonhole listener's listen label (default: the only one)")
	ph.AddCommand(id)
	return ph
}

// pigeonholeListener finds the pigeonhole listener labelled listen, or the
// only one when listen is empty.
func pigeonholeListener(configPath, listen string) (*config.Listener, error) {
	cfg, err := config.LoadServer(configPath)
	if err != nil {
		return nil, err
	}
	var found []*config.Listener
	for i := range cfg.Listeners {
		l := &cfg.Listeners[i]
		if l.Transport != pigeonhole.Name {
			continue
		}
		label, err := pigeonhole.Label(l.Listen)
		if err != nil {
			return nil, err
		}
		if listen == "" || label == listen {
			found = append(found, l)
		}
	}
	switch len(found) {
	case 0:
		return nil, errNoPigeonholeListener
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("%d pigeonhole listeners; name one with --%s", len(found), flagListener)
}

// startupNotes are the lines noiseshd prints for its pigeonhole listeners:
// the address each one's clients dial. Under privilege separation the
// listener line shows only the label.
func startupNotes(cfg *config.Server) []string {
	var out []string
	for _, l := range cfg.Listeners {
		if l.Transport != pigeonhole.Name {
			continue
		}
		label, err := pigeonhole.Label(l.Listen)
		if err != nil {
			out = append(out, fmt.Sprintf("pigeonhole listener %q (experimental): %v", l.Listen, err))
			continue
		}
		id, err := pigeonhole.ServiceID(l.StateDir, label)
		if err != nil {
			out = append(out, fmt.Sprintf("pigeonhole listener %q (experimental): %v", label, err))
			continue
		}
		out = append(out, fmt.Sprintf("pigeonhole listener %q (experimental): clients set address = %q in their [[host]]", label, pigeonhole.FormatServiceID(id)))
	}
	return out
}
