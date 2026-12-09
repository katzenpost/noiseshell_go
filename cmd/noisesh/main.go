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
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/version"
	"github.com/katzenpost/noiseshell_go/master"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/term"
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
	var identity noise.StaticKey
	knownHostsPath := filepath.Join(cfgDir, config.KnownHostsFile)
	agentKey, agentClose, agentFP, err := agentIdentity(inv, proto, host.Address, host.Identity, knownHostsPath)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	if agentKey != nil {
		defer agentClose()
		identity = agentKey
		log.Debug("identity", "agent", agentFP)
	} else {
		paths, err := identityPaths(inv.Identities, host.Identity, proto.Scheme())
		if err != nil {
			return sshcompat.ExitConnectionError, err
		}
		id, idPath, err := loadIdentity(paths, proto.Scheme(), inv.PassphraseFD)
		if err != nil {
			return sshcompat.ExitConnectionError, err
		}
		identity = id
		log.Debug("identity", "file", idPath)
	}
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

	// Terminal and connection-sharing decisions, before anything prompts.
	stdinFile, _ := stdin.(*os.File)
	if inv.StdinNull {
		stdin, stdinFile = nil, nil
	}
	stdinIsTTY := stdinFile != nil && term.IsTerminal(int(stdinFile.Fd()))
	var ptyReq *channel.PTY
	if wantTTY(inv, stdinIsTTY) {
		ptyReq = ptyRequest(stdinFile)
	}
	share, err := controlMaster(inv)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	var sockPath string
	if share {
		if runtimeDir, err := config.RuntimeDir(); err == nil {
			protoStr, _ := proto.String()
			sockPath = master.SocketPath(runtimeDir, host.Address, remoteUser, protoStr)
		} else {
			log.Debug("connection sharing off", "reason", err)
		}
	}
	// Thin client: a master already holds the connection.
	if sockPath != "" && !inv.NoCommand && stdinFile != nil {
		outFile, okOut := stdout.(*os.File)
		errFile, okErr := stderr.(*os.File)
		if okOut && okErr {
			if mc, err := master.Connect(sockPath); err == nil {
				log.Debug("using connection master", "socket", sockPath)
				restore, resize := restoreNone, (<-chan channel.Winch)(nil)
				if ptyReq != nil {
					restore, resize = terminalSession(ctx, stdinFile)
				}
				defer restore()
				code, err := mc.Run(ctx, master.Request{Command: inv.Command, Env: sendEnv(inv), PTY: ptyReq}, stdinFile, outFile, errFile, resize)
				if err != nil {
					return sshcompat.ExitConnectionError, err
				}
				return code, nil
			} else if !errors.Is(err, master.ErrNoMaster) {
				log.Warn("connection master unusable; connecting directly", "err", err)
			}
		}
	}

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
	// Become the master for later invocations of the same tuple.
	var ms *master.Server
	if sockPath != "" {
		ms, err = master.Listen(sockPath)
		if err != nil {
			log.Debug("not becoming connection master", "err", err)
			ms = nil
		} else {
			log.Debug("connection master", "socket", sockPath)
			go ms.Serve(ctx, func(ctx context.Context, req master.Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error) {
				return session.Run(ctx, c.Mux, session.Request{Command: req.Command, Env: req.Env, PTY: req.PTY, Resize: resize}, stdio, log)
			})
			defer ms.Close()
		}
	}
	waitMaster := func() {
		if ms != nil {
			ms.WaitIdle(ctx)
		}
	}
	if inv.NoCommand {
		<-ctx.Done()
		return 0, nil
	}
	req := session.Request{Command: inv.Command, Env: sendEnv(inv), PTY: ptyReq}
	restore := restoreNone
	if ptyReq != nil {
		restore, req.Resize = terminalSession(ctx, stdinFile)
	}
	code, err := session.Run(ctx, c.Mux, req, session.Stdio{Stdin: stdin, Stdout: stdout, Stderr: stderr}, log)
	restore()
	if err != nil {
		if ctx.Err() != nil {
			return sshcompat.ExitConnectionError, ctx.Err()
		}
		if errors.Is(err, mux.ErrRefused) {
			return sshcompat.ExitConnectionError, fmt.Errorf(msgRefused, host.Address)
		}
		return sshcompat.ExitConnectionError, err
	}
	waitMaster()
	return code, nil
}

// restoreNone is the terminal restore function when nothing was changed.
func restoreNone() {}

// controlMaster reads -o ControlMaster: auto or yes (default) share, no
// does not.
func controlMaster(inv *sshcompat.Invocation) (bool, error) {
	v := inv.OptionValues(optionControlMaster)
	if len(v) == 0 {
		return true, nil
	}
	switch strings.ToLower(v[len(v)-1]) {
	case master.ValueAuto, master.ValueYes:
		return true, nil
	case master.ValueNo:
		return false, nil
	}
	return false, fmt.Errorf("%w: ControlMaster must be auto, yes or no", sshcompat.ErrUsage)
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
