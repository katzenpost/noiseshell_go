// Command noiseshd is the server. It runs privilege-separated by default
// (PLAN section 4, D3): one binary re-execs itself with a hidden --role
// flag for each child (key, transport, one session per connection), the
// role dispatch being the switch in this file so that splitting into
// separate binaries later is a build change, not a design change.
// --no-privsep runs every role in one process, for development.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/forward"
	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/privsep"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

const (
	name  = "noiseshd"
	short = "noisesh server with sshd-style privilege separation"
	long  = `noiseshd listens on the transports and protocol instances named in its
config file and spawns one sandboxed child per role: a key holder, a
transport that runs every handshake, and one session per connection run as
the authenticated user. It refuses to start without an explicit listen
address. Run as root it serves every account; run unprivileged it serves
only its own. --no-privsep runs every role in this process (development).`
	flagConfig  = "config"
	flagVerbose = "verbose"
)

func main() {
	root := cli.NewRoot(name, short, long)
	var configPath, role, user, home, shell, fileRoot string
	var acceptEnv, fileAllow, fileDeny []string
	var noPrivsep, verbose, fileReadOnly, fwdLocal, fwdRemote, fwdGateway bool
	root.Flags().StringVar(&configPath, flagConfig, filepath.Join(config.SystemConfigDir, config.ServerConfigFile), "server configuration file")
	root.Flags().BoolVar(&noPrivsep, privsep.NoPrivsepFlag, false, "run every role in this process as the current user")
	root.Flags().BoolVarP(&verbose, flagVerbose, "v", false, "debug logging")
	root.Flags().StringVar(&role, privsep.RoleFlag, "", "child role (internal)")
	root.Flags().StringVar(&user, privsep.FlagUser, "", "session account (internal)")
	root.Flags().StringVar(&home, privsep.FlagHome, "", "session home (internal)")
	root.Flags().StringVar(&shell, privsep.FlagShell, "", "session shell (internal)")
	root.Flags().StringArrayVar(&acceptEnv, privsep.FlagAcceptEnv, nil, "session env allowlist (internal)")
	root.Flags().StringVar(&fileRoot, privsep.FlagFileRoot, "", "file-mode root (internal)")
	root.Flags().BoolVar(&fileReadOnly, privsep.FlagFileReadOnly, false, "file-mode read-only (internal)")
	root.Flags().StringArrayVar(&fileAllow, privsep.FlagFileAllow, nil, "file-mode allowed ops (internal)")
	root.Flags().StringArrayVar(&fileDeny, privsep.FlagFileDeny, nil, "file-mode denied ops (internal)")
	root.Flags().BoolVar(&fwdLocal, privsep.FlagForwardLocal, false, "allow direct_tcp (internal)")
	root.Flags().BoolVar(&fwdRemote, privsep.FlagForwardRemote, false, "allow tcpip_forward (internal)")
	root.Flags().BoolVar(&fwdGateway, privsep.FlagForwardGateway, false, "remote forwards may bind non-loopback (internal)")
	for _, f := range []string{privsep.RoleFlag, privsep.FlagUser, privsep.FlagHome, privsep.FlagShell, privsep.FlagAcceptEnv, privsep.FlagFileRoot, privsep.FlagFileReadOnly, privsep.FlagFileAllow, privsep.FlagFileDeny, privsep.FlagForwardLocal, privsep.FlagForwardRemote, privsep.FlagForwardGateway} {
		if err := root.Flags().MarkHidden(f); err != nil {
			panic(err)
		}
	}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return dispatch(role, configPath, noPrivsep, verbose, privsep.SessionParams{
			User: user, Home: home, Shell: shell, AcceptEnv: acceptEnv,
			FileRoot: fileRoot, File: privsep.FilePolicy{ReadOnly: fileReadOnly, Allow: fileAllow, Deny: fileDeny},
			Forwarding: forward.Policy{AllowLocal: fwdLocal, AllowRemote: fwdRemote, GatewayPorts: fwdGateway},
		})
	}
	root.AddCommand(pigeonholeCommand(&configPath), hostLineCommand(), fingerprintCommand())
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}

// logFor builds the child's logger on its inherited log descriptor (fd 3),
// the separate log channel each role has, falling back to stderr.
func logFor(verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	w := os.NewFile(uintptr(privsep.LogFD()), "log")
	if w == nil {
		w = os.Stderr
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

// dispatch is the one switch that maps a role to its process body.
func dispatch(role, configPath string, noPrivsep, verbose bool, sp privsep.SessionParams) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch role {
	case "":
		return parent(ctx, configPath, noPrivsep, verbose)
	case privsep.RoleKey:
		return privsep.RunKey(logFor(verbose))
	case privsep.RoleTransport:
		return privsep.RunTransport(ctx, logFor(verbose))
	case privsep.RoleSession:
		return privsep.RunSession(ctx, sp, logFor(verbose))
	}
	return fmt.Errorf("unknown --%s %q; valid: %s", privsep.RoleFlag, role, strings.Join(privsep.Roles, ", "))
}

// parent is the broker process: privilege-separated by default, or, with
// --no-privsep, every role in this process.
func parent(ctx context.Context, configPath string, noPrivsep, verbose bool) error {
	cfg, err := config.LoadServer(configPath)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if err := privsep.CheckSandboxStartup(cfg, noPrivsep, log); err != nil {
		return err
	}
	if noPrivsep {
		return runInProcess(ctx, cfg, log)
	}
	return runPrivsep(ctx, cfg, log, verbose)
}

// runPrivsep spawns and supervises the role processes.
func runPrivsep(ctx context.Context, cfg *config.Server, log *slog.Logger, verbose bool) error {
	sup, err := privsep.NewSupervisor(cfg, log)
	if err != nil {
		return err
	}
	sup.Verbose = verbose
	if err := sup.Bind(ctx); err != nil {
		return err
	}
	for _, line := range sup.Addrs() {
		fmt.Fprintln(os.Stderr, line)
	}
	for _, line := range startupNotes(cfg) {
		fmt.Fprintln(os.Stderr, line)
	}
	fmt.Fprintf(os.Stderr, "host key: %s %s\n", sup.Fingerprint(), sup.Scheme())
	return sup.Run(ctx)
}

// runInProcess is the development path: the broker serves every role itself.
func runInProcess(ctx context.Context, cfg *config.Server, log *slog.Logger) error {
	broker, err := privsep.NewBroker(cfg, all.Registry(), log)
	if err != nil {
		return err
	}
	endpoints, err := broker.Listen(ctx)
	if err != nil {
		return err
	}
	for _, e := range endpoints {
		fmt.Fprintf(os.Stderr, "listening: %s %s protocol=%s\n", e.Config.Transport, e.Addr, e.Config.Protocol)
		for _, line := range broker.HostLines(e) {
			fmt.Fprintf(os.Stderr, "host line: %s\n", line)
		}
	}
	for _, line := range startupNotes(cfg) {
		fmt.Fprintln(os.Stderr, line)
	}
	fmt.Fprintf(os.Stderr, "host key: %s %s, sessions run as %s\n", broker.Key.Fingerprint(), broker.Key.Scheme(), broker.User())
	return broker.Serve(ctx)
}
