package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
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

// sequence is a fresh report, or a clear when the command cannot be
// reported, so an older report never outlives it.
func (r *resumer) sequence() string {
	s, err := osc7577.Report(r.token, os.Getpid(), time.Now().Unix(), r.argv, r.cwd)
	if err == nil {
		return s
	}
	r.log.Debug("not reporting resume command", "err", err)
	s, _ = osc7577.Clear(r.token, os.Getpid(), time.Now().Unix())
	return s
}

// report tells the terminal how to resume, once, while nothing else is
// writing to the terminal (the thin client: the master writes the passed
// descriptor itself, so a report on SIGCONT could land inside its output).
func (r *resumer) report() {
	if r == nil {
		return
	}
	io.WriteString(r.out, r.sequence())
}

// watch reports now and again each time the process is continued after a
// stop (kill -STOP, then SIGCONT), when the shell that had the terminal in
// the meantime may have replaced the report. The session writes through
// the returned writer, which puts each report between the remote side's
// escape sequences. Call stop when the session ends.
func (r *resumer) watch(out io.Writer) (w io.Writer, stop func()) {
	if r == nil {
		return out, func() {}
	}
	sp := osc7577.NewSplicer(out)
	sp.Splice(r.sequence())
	ctx, cancel := context.WithCancel(context.Background())
	cont := make(chan os.Signal, 1)
	signal.Notify(cont, syscall.SIGCONT)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-cont:
				sp.Splice(r.sequence())
			}
		}
	}()
	return sp, func() {
		signal.Stop(cont)
		cancel()
		<-done
	}
}

// clear withdraws the report. Call it only when the remote shell exited,
// after the session's writes: a signal or a lost connection leaves the
// report so the terminal brings the session back.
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
