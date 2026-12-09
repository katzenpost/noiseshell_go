// Command noisesh is the client: an ssh-compatible command line over a
// Noise or PQ Noise handshake (PLAN sections 2 and 5). Phase 2a: exec and
// shell without a PTY, stdin/stdout/stderr passthrough with ssh's
// half-close rules, exit status propagation, -o SendEnv, host keys with
// StrictHostKeyChecking semantics, identity files with passphrases.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/version"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

const (
	name  = "noisesh"
	use   = "noisesh [-46GNnqsTtVv] [-E log_file] [-F configfile] [-i identity] [-J destination] [-l login_name] [-o option] [-p port] [-W host:port] [user@]host [command ...]"
	short = "remote shell over a Noise or PQ Noise handshake, ssh-compatible flags"
	long  = `noisesh connects to a noiseshd and runs a shell or a command, with the ssh(1)
flag subset that rsync, git, scp and sftp rely on. Flags are getopt-style:
clustered (-vvT), values attached (-p2222) or detached (-p 2222), parsing
stops at the destination and everything after it is the remote command.

The destination names a [[host]] entry of $XDG_CONFIG_HOME/noisesh/config.toml
or is a literal host[:port]; -p replaces the port. Acted on: -l -p -i -o
SendEnv= -o StrictHostKeyChecking= -T -q -v -G -N -n -F. Other ssh flags
are accepted and ignored with a warning under -v.`
)

var (
	errNoProtocol = errors.New("no protocol for this host: add a [[host]] entry with protocol = \"<name>\" or set [defaults] protocol, where <name>.toml is in $XDG_CONFIG_HOME/noisesh/protocols")
	errNotYet     = errors.New("not implemented in this phase")
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the process: tests call it with their own streams.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := cli.NewRoot(use, short, long)
	root.DisableFlagParsing = true
	root.Args = cobra.ArbitraryArgs
	root.SetOut(stdout)
	root.SetErr(stderr)
	code := 0
	root.RunE = func(cmd *cobra.Command, args []string) error {
		var err error
		code, err = client(cmd, args, stdin, stdout, stderr)
		return err
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return sshcompat.ExitConnectionError
	}
	return code
}

func client(cmd *cobra.Command, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	inv, err := sshcompat.Parse(args)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	switch {
	case inv.Version:
		fmt.Fprintf(stdout, "%s version %s\n", name, version.Version)
		return 0, nil
	case inv.Help:
		return 0, cmd.Help()
	}
	if inv.Verbose > 0 {
		for _, f := range inv.Ignored {
			fmt.Fprintf(stderr, "%s: ignoring unsupported ssh option %s\n", name, f)
		}
	}
	if inv.PrintConfig {
		return 0, inv.WriteConfig(stdout, localUser(), config.DefaultPort)
	}
	if inv.StdioForward != "" || inv.JumpHosts != "" || inv.Subsystem {
		return sshcompat.ExitConnectionError, fmt.Errorf("-W, -J and -s: %w", errNotYet)
	}
	log := newLogger(stderr, inv)

	cfgDir, err := config.ConfigDir()
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	cfgPath := inv.ConfigFile
	if cfgPath == "" {
		cfgPath = filepath.Join(cfgDir, config.ClientConfigFile)
	}
	cfg, err := config.LoadClient(cfgPath)
	if errors.Is(err, os.ErrNotExist) && inv.ConfigFile == "" {
		cfg = &config.Client{}
	} else if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	host := cfg.Resolve(inv.Host, inv.Port)
	if host.Protocol == "" {
		return sshcompat.ExitConnectionError, fmt.Errorf("%s: %w", inv.Host, errNoProtocol)
	}
	pf, err := config.LoadProtocolNamed(filepath.Join(cfgDir, config.ProtocolsDir), host.Protocol)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	proto := pf.Protocol
	remoteUser := inv.User
	if remoteUser == "" {
		remoteUser = host.User
	}
	if remoteUser == "" {
		remoteUser = localUser()
	}
	paths, err := identityPaths(inv.Identities, host.Identity, proto.Scheme())
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	identity, idPath, err := loadIdentity(paths, proto.Scheme(), inv.PassphraseFD)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	log.Debug("identity", "file", idPath)
	policyName := defaultPolicy
	if v := inv.OptionValues(optionStrictHostKeyChecking); len(v) > 0 {
		policyName = v[len(v)-1]
	}
	policy, err := conn.ParsePolicy(policyName)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	c, err := conn.Dial(ctx, conn.DialOptions{
		Registry:   all.Registry(),
		Host:       host,
		Protocol:   proto,
		Identity:   identity,
		User:       remoteUser,
		KnownHosts: &conn.FileKnownHosts{Path: filepath.Join(cfgDir, config.KnownHostsFile)},
		Policy:     policy,
		Confirm:    confirmHostKey(),
		Log:        log,
	})
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	defer c.Close()
	if c.HostKeyNew && !inv.Quiet {
		fmt.Fprintf(stderr, "Warning: permanently added %s to the list of known hosts.\n", host.Address)
	}
	if inv.NoCommand {
		<-ctx.Done()
		return 0, nil
	}
	req := session.Request{Command: inv.Command, Env: sendEnv(inv)}
	if stdin == nil || inv.StdinNull {
		stdin = nil
	}
	code, err := session.Run(ctx, c.Mux, req, session.Stdio{Stdin: stdin, Stdout: stdout, Stderr: stderr}, log)
	if err != nil {
		if ctx.Err() != nil {
			return sshcompat.ExitConnectionError, ctx.Err()
		}
		return sshcompat.ExitConnectionError, err
	}
	return code, nil
}

// sendEnv collects -o SendEnv=NAME values that are set locally. Patterns
// with * and ? match as in ssh_config.
func sendEnv(inv *sshcompat.Invocation) []channel.Env {
	var out []channel.Env
	for _, pat := range inv.OptionValues(optionSendEnv) {
		for _, kv := range os.Environ() {
			k, v, ok := cutEnv(kv)
			if !ok {
				continue
			}
			if m, _ := filepath.Match(pat, k); m {
				out = append(out, channel.Env{Name: k, Value: v})
			}
		}
	}
	return out
}

func cutEnv(kv string) (string, string, bool) {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], i > 0
		}
	}
	return "", "", false
}

// newLogger maps -q and -v to slog levels on stderr: warnings by default,
// debug under -v, errors only under -q.
func newLogger(stderr io.Writer, inv *sshcompat.Invocation) *slog.Logger {
	level := slog.LevelWarn
	switch {
	case inv.Verbose > 0:
		level = slog.LevelDebug
	case inv.Quiet:
		level = slog.LevelError
	}
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
}

func localUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return os.Getenv("USER")
}
