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
	"github.com/katzenpost/noiseshell_go/internal/cli"
	"github.com/katzenpost/noiseshell_go/internal/version"
	"github.com/katzenpost/noiseshell_go/master"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/osc7577"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/term"
)

const (
	name  = "noisesh"
	use   = "noisesh [-46GNnqsTtVv] [-E log_file] [-F configfile] [-i identity] [-J destination] [-l login_name] [-o option] [-p port] [-W host:port] [--predict=adaptive|always|never|experimental] [user@]host [command ...]\n  noisesh file <ls|get|put|rm|mkdir|stat> [-r] [flags] [user@]host[:path] [path ...]"
	short = "remote shell over a Noise or PQ Noise handshake, ssh-compatible flags"
	long  = `noisesh connects to a noiseshd and runs a shell or a command, with the ssh(1)
flag subset that rsync, git, scp and sftp rely on. Flags are getopt-style:
clustered (-vvT), values attached (-p2222) or detached (-p 2222), parsing
stops at the destination and everything after it is the remote command.

The destination names a [[host]] entry of ~/.noisesh/config.toml
or is a literal host[:port]; -p replaces the port. Acted on: -l -p -i -o
SendEnv= -o StrictHostKeyChecking= -T -q -v -G -N -n -F. Other ssh flags
are accepted and ignored with a warning under -v.

--predict picks predictive local echo on a terminal, as mosh: adaptive
(the default) shows typed characters before the server echoes them when
the round trip is long, always whenever confident, never not at all,
experimental at once.

"noisesh file" is file mode (noisesh file --help): a host literally named
"file" must be written user@file or file:port.`
)

var (
	errNoProtocol = errors.New("no protocol for this host: add a [[host]] entry with protocol = \"<name>\" or set [defaults] protocol, where <name>.toml is in ~/.noisesh")
	errNotYet     = errors.New("not implemented in this phase")
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the process: tests call it with their own streams.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Taken before anything else so no child and no -o SendEnv can pass
	// the terminal's resume token on (OSC 7577 forbids sending it).
	resumeToken, _ := osc7577.TakeToken()
	root := cli.NewRoot(use, short, long)
	root.DisableFlagParsing = true
	root.Args = cobra.ArbitraryArgs
	root.SetOut(stdout)
	root.SetErr(stderr)
	code := 0
	root.RunE = func(cmd *cobra.Command, args []string) error {
		var err error
		code, err = client(cmd, args, resumeToken, stdin, stdout, stderr)
		return err
	}
	// The file subcommand is dispatched here, on the first argument alone,
	// so that a destination named "file" with a user@ prefix or a port still
	// reaches the shell path; it is added to cobra for help and completion.
	fileCmd := newFileCommand(stdin, stdout, stderr)
	if len(args) > 0 && args[0] == fileCmdName && !(len(args) > 1 && (args[1] == "-h" || args[1] == "--help")) {
		code, err := fileMain(args[1:], stdin, stdout, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "%s %s: %v\n", name, fileCmdName, err)
			return sshcompat.ExitConnectionError
		}
		return code
	}
	if len(args) > 0 && (args[0] == fileCmdName || args[0] == "completion" || args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd || args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		root.AddCommand(fileCmd)
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return sshcompat.ExitConnectionError
	}
	return code
}

func client(cmd *cobra.Command, args []string, resumeToken string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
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
	fwd, err := parseForwards(inv)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	t, err := prepare(inv, stderr)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	defer t.close()
	log, host := t.log, t.host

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
	resume := newResumer(resumeToken, inv, args, ptyReq != nil && isTerminal(stdout), stdout, log)
	predicted, err := predictMode(inv, ptyReq, stdout)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	// Thin client: a master already holds the connection. Forwards need
	// their own connection (the master does not take them), as -N does.
	if !inv.NoCommand && !fwd.any() && stdinFile != nil {
		outFile, okOut := stdout.(*os.File)
		errFile, okErr := stderr.(*os.File)
		if okOut && okErr {
			if mc := t.masterClient(); mc != nil {
				mctx, mcancel := context.WithCancel(ctx)
				restore, resize := restoreNone, (<-chan channel.Winch)(nil)
				if ptyReq != nil {
					restore, resize = terminalSession(mctx, stdinFile)
				}
				resume.report()
				code, err := mc.Run(mctx, master.Request{Command: inv.Command, Env: sendEnv(inv), PTY: ptyReq, Predict: modeName(predicted)}, stdinFile, outFile, errFile, resize)
				restore()
				mcancel()
				switch {
				case errors.Is(err, master.ErrNotAccepted):
					// The master was exiting and ran nothing: connect directly.
					log.Debug("connection master did not accept; connecting directly", "err", err)
				case err != nil:
					return sshcompat.ExitConnectionError, err
				default:
					resume.clear()
					return code, nil
				}
			}
		}
	}

	c, err := t.dial(ctx)
	if err != nil {
		return sshcompat.ExitConnectionError, err
	}
	defer c.Close()
	if c.HostKeyNew && !inv.Quiet {
		fmt.Fprintf(stderr, "Warning: permanently added %s to the list of known hosts.\n", host.Address)
	}
	// Become the master for later invocations of the same tuple.
	var ms *master.Server
	if t.sockPath != "" {
		ms, err = master.Listen(t.sockPath)
		if err != nil {
			log.Debug("not becoming connection master", "err", err)
			ms = nil
		} else {
			log.Debug("connection master", "socket", t.sockPath)
			ms.OpenFile = func(ctx context.Context) (io.ReadWriteCloser, error) {
				return c.Mux.Open(ctx, channel.TypeFile, nil)
			}
			go ms.Serve(ctx, func(ctx context.Context, req master.Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error) {
				mode, _ := parseMode(req.Predict)
				return session.Run(ctx, c.Mux, session.Request{Command: req.Command, Env: req.Env, PTY: req.PTY, Resize: resize, Predict: mode, Roam: roamer(c.Conn), LateNote: lateNote(host)}, stdio, log)
			})
			defer ms.Close()
		}
	}
	waitMaster := func() {
		if ms != nil {
			ms.Drain(ctx)
		}
	}
	if fwd.any() {
		report := func(s string) {
			if !inv.Quiet {
				fmt.Fprintln(stderr, s)
			}
		}
		if err := fwd.start(ctx, c.Mux, log, report); err != nil {
			return sshcompat.ExitConnectionError, err
		}
	}
	if inv.NoCommand {
		<-ctx.Done()
		return 0, nil
	}
	req := session.Request{Command: inv.Command, Env: sendEnv(inv), PTY: ptyReq, Predict: predicted, Roam: roamer(c.Conn), LateNote: lateNote(host)}
	restore := restoreNone
	if ptyReq != nil {
		restore, req.Resize = terminalSession(ctx, stdinFile)
	}
	sessionOut, stopResume := resume.watch(stdout)
	code, err := session.Run(ctx, c.Mux, req, session.Stdio{Stdin: stdin, Stdout: sessionOut, Stderr: stderr}, log)
	stopResume()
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
	resume.clear()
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
