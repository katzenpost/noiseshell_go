package main

import (
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/katzenpost/noiseshell_go/osc7577"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/term"
)

// resumer reports this interactive session to a terminal that supports
// OSC 7577, so the terminal can run the same noisesh command again after
// it restarts, and withdraws the report when the remote shell exits. A
// nil *resumer does nothing.
type resumer struct {
	token string
	argv  []string
	cwd   string
	out   io.Writer
	log   *slog.Logger
}

// newResumer returns nil unless the terminal set a token and this is an
// interactive shell on a terminal: a remote command is not reported, as
// running it again on resume could repeat its effects, and neither is a
// session that reads a passphrase from a descriptor the resumed command
// would not have. args are the command line after the program name.
func newResumer(token string, inv *sshcompat.Invocation, args []string, pty bool, out io.Writer, log *slog.Logger) *resumer {
	if token == "" || !pty || inv.Command != "" || inv.NoCommand || inv.PassphraseFD != sshcompat.NoFD {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		exe = name
	}
	cwd, _ := os.Getwd()
	return &resumer{token: token, argv: append([]string{exe}, args...), cwd: cwd, out: out, log: log}
}

// report tells the terminal how to resume; call it once the session is
// about to run, with a fresh time each call.
func (r *resumer) report() {
	if r == nil {
		return
	}
	s, err := osc7577.Report(r.token, os.Getpid(), time.Now().Unix(), r.argv, r.cwd)
	if err != nil {
		r.log.Debug("not reporting resume command", "err", err)
		// A command that cannot be reported must not leave an older one.
		r.clear()
		return
	}
	io.WriteString(r.out, s)
}

// clear withdraws the report. Call it only when the remote shell exited;
// a signal or a lost connection leaves the report so the terminal brings
// the session back.
func (r *resumer) clear() {
	if r == nil {
		return
	}
	if s, err := osc7577.Clear(r.token, os.Getpid(), time.Now().Unix()); err == nil {
		io.WriteString(r.out, s)
	}
}

// isTerminal reports whether w is a terminal: reports go where the
// terminal reads them, never into a pipe or file.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}
