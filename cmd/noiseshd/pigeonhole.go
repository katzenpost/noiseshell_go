//go:build pigeonhole

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/pigeonhole"
)

// The voucher commands: the operator mints one Contact Voucher per client
// and hands its code over out of band (docs/spec section 13).
const (
	flagName     = "name"
	flagListener = "listener"
	// voucherTimeout bounds a command's mixnet traffic: one box write.
	voucherTimeout = 10 * time.Minute
)

var errNoPigeonholeListener = errors.New("no [[listener]] with transport = \"pigeonhole\" (and that listen label) in the config")

func pigeonholeCommand(configPath *string) *cobra.Command {
	ph := &cobra.Command{Use: "pigeonhole", Short: "manage the experimental pigeonhole transport"}
	v := &cobra.Command{Use: "voucher", Short: "mint, list and revoke Contact Vouchers for pigeonhole clients"}
	ph.AddCommand(v)
	var clientName, listener string
	addFlags := func(c *cobra.Command, withName bool) {
		c.Flags().StringVar(configPath, flagConfig, *configPath, "server configuration file")
		c.Flags().StringVar(&listener, flagListener, "", "the pigeonhole listener's listen label (default: the only one)")
		if withName {
			c.Flags().StringVar(&clientName, flagName, "", "the client's name: its connections' remote address, and the handle to revoke it")
			if err := c.MarkFlagRequired(flagName); err != nil {
				panic(err)
			}
		}
	}
	newCmd := &cobra.Command{
		Use:   "new",
		Short: "mint a single-use voucher for one client; its code goes to stdout",
		Long: `Mints a Contact Voucher for one client and publishes it (one mixnet write,
about half a minute). The code is printed on stdout, in groups of eight;
hand it to the client over a channel you trust and have them put it in a
file named by voucher_file in their [[host]]. The first connection redeems
it; the client keeps the link it opens, and a used voucher is worthless.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lc, err := pigeonholeListener(*configPath, listener)
			if err != nil {
				return err
			}
			t, err := pigeonhole.Open(transport.Options{Daemon: lc.Daemon, StateDir: lc.StateDir})
			if err != nil {
				return err
			}
			defer t.Close()
			ctx, cancel := context.WithTimeout(cmd.Context(), voucherTimeout)
			defer cancel()
			v, err := t.MintVoucher(ctx, lc.Listen, clientName)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), pigeonhole.FormatVoucherCode(v))
			fmt.Fprintf(cmd.ErrOrStderr(), "voucher %q for listener %q, check %s: give the code to that client only.\n", clientName, label(lc.Listen), pigeonhole.VoucherCheck(v))
			return nil
		},
	}
	addFlags(newCmd, true)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list pending vouchers and the links redeemed ones became",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lc, err := pigeonholeListener(*configPath, listener)
			if err != nil {
				return err
			}
			return listVouchers(cmd.OutOrStdout(), lc)
		},
	}
	addFlags(listCmd, false)
	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "withdraw a pending voucher, or end a client's link",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lc, err := pigeonholeListener(*configPath, listener)
			if err != nil {
				return err
			}
			t, err := pigeonhole.Open(transport.Options{Daemon: lc.Daemon, StateDir: lc.StateDir})
			if err != nil {
				return err
			}
			defer t.Close()
			ctx, cancel := context.WithTimeout(cmd.Context(), voucherTimeout)
			defer cancel()
			return t.RevokeVoucher(ctx, lc.Listen, clientName)
		},
	}
	addFlags(revokeCmd, true)
	v.AddCommand(newCmd, listCmd, revokeCmd)
	return ph
}

func label(listen string) string {
	if listen == "" {
		return pigeonhole.DefaultListenerName
	}
	return listen
}

// pigeonholeListener finds the pigeonhole listener named by listen, or the
// only one when listen is empty.
func pigeonholeListener(configPath, listen string) (*config.Listener, error) {
	cfg, err := config.LoadServer(configPath)
	if err != nil {
		return nil, err
	}
	var found []*config.Listener
	for i := range cfg.Listeners {
		l := &cfg.Listeners[i]
		if l.Transport == pigeonhole.Name && (listen == "" || label(l.Listen) == listen) {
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

func listVouchers(w io.Writer, lc *config.Listener) error {
	st, err := pigeonhole.ListVouchers(&pigeonhole.FileStore{Dir: lc.StateDir}, lc.Listen)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATE\tCHECK\tMINTED")
	for _, s := range st {
		if s.Linked {
			fmt.Fprintf(tw, "%s\tlinked\t-\t-\n", s.Name)
			continue
		}
		fmt.Fprintf(tw, "%s\tpending\t%s\t%s\n", s.Name, s.Check, s.Created.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}

// startupNotes are the lines noiseshd prints for its pigeonhole listeners:
// what is pending and linked, and how to mint a voucher.
func startupNotes(cfg *config.Server) []string {
	var out []string
	for _, l := range cfg.Listeners {
		if l.Transport != pigeonhole.Name {
			continue
		}
		st, _ := pigeonhole.ListVouchers(&pigeonhole.FileStore{Dir: filepath.Clean(l.StateDir)}, l.Listen)
		pending, linked := 0, 0
		for _, s := range st {
			if s.Linked {
				linked++
			} else {
				pending++
			}
		}
		out = append(out, fmt.Sprintf("pigeonhole listener %q (experimental): %d pending vouchers, %d links; mint one per client with: %s pigeonhole voucher new --%s NAME", label(l.Listen), pending, linked, name, flagName))
	}
	return out
}
