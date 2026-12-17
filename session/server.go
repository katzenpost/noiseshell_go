package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/sessionfsm"
	"github.com/katzenpost/noiseshell_go/term"
)

// ServerOptions configures Serve.
type ServerOptions struct {
	// User is the account the session runs as (this phase: the server's
	// own); it fills USER and LOGNAME.
	User string
	// Home is the account's home directory: it fills HOME and is where
	// the command starts (/ when it cannot be entered); empty uses the
	// process's $HOME.
	Home string
	// Shell runs commands and is the login shell; empty uses $SHELL, then
	// DefaultShell.
	Shell string
	// AcceptEnv reports whether an env request for name is honoured.
	AcceptEnv func(name string) bool
	// Log receives debug lines; nil discards.
	Log *slog.Logger
}

// ErrAlreadyRunning is the reply reason when a second exec or shell
// arrives.
var ErrAlreadyRunning = errors.New("session: a command is already running")

// Serve runs one session channel to completion.
func Serve(ctx context.Context, in mux.Incoming, opts ServerOptions) error {
	ch, err := in.Accept()
	if err != nil {
		return err
	}
	s := &server{ch: ch, opts: opts, log: logger(opts.Log)}
	return s.run(ctx)
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

// server runs one session. Its run loop is the only owner of the
// lifecycle state: requests, process events and timers arrive as
// messages, step a sessionfsm.Server and the loop executes the effects.
type server struct {
	ch   mux.Channel
	opts ServerOptions
	log  *slog.Logger
	env  []string

	pty  *channel.PTY // the pty request, if any, before start
	ptmx *os.File     // the pty master once started

	st      sessionfsm.Server
	command string       // the exec string; empty for the shell
	cur     *mux.Request // the request a Reply effect answers
	cmd     *exec.Cmd
	outputs []*os.File            // our read ends of the command's output
	events  chan sessionfsm.Event // process and exit-report events
	timer   <-chan time.Time      // the hangup grace period
	drainT  <-chan time.Time      // the output drain grace after the exit
	closing atomic.Bool           // CloseOutput: read output only until it pauses
	beginIO func()                // starts the copying once start was answered
	tasks   sync.WaitGroup        // goroutines started for the command
}

// serverEvents bounds the events in flight: the exit, the drain and the
// exit report's answer, each sent once.
const serverEvents = 3

func (s *server) run(ctx context.Context) error {
	s.events = make(chan sessionfsm.Event, serverEvents)
	defer s.cleanup()
	reqs := s.ch.Requests()
	done := ctx.Done()
	var err error
	for s.st.Phase != sessionfsm.Done {
		select {
		case req, ok := <-reqs:
			if !ok {
				// The client closed the channel.
				reqs = nil
				s.step(ctx, sessionfsm.Event{Kind: sessionfsm.PeerClosed})
				continue
			}
			s.handle(ctx, req)
		case e := <-s.events:
			s.step(ctx, e)
		case <-done:
			done, err = nil, ctx.Err()
			s.step(ctx, sessionfsm.Event{Kind: sessionfsm.Cancelled})
		case <-s.timer:
			s.timer = nil
			s.step(ctx, sessionfsm.Event{Kind: sessionfsm.HangupTimeout})
		case <-s.drainT:
			s.drainT = nil
			s.step(ctx, sessionfsm.Event{Kind: sessionfsm.DrainTimeout})
		}
	}
	return err
}

// cleanup closes the channel and unblocks and waits for the command's
// goroutines (output readers stay blocked if a grandchild holds a pipe).
func (s *server) cleanup() {
	s.ch.Close()
	for _, f := range s.outputs {
		f.Close()
	}
	s.tasks.Wait()
}

// step feeds the machine one event and executes its effects in order.
func (s *server) step(ctx context.Context, e sessionfsm.Event) {
	var effs []sessionfsm.Effect
	s.st, effs = s.st.Step(e)
	for _, eff := range effs {
		switch eff.Kind {
		case sessionfsm.StartProcess:
			if err := s.start(ctx, s.command); err != nil {
				s.log.Warn("start failed", "err", err)
				s.step(ctx, sessionfsm.Event{Kind: sessionfsm.StartFailed})
			} else {
				s.step(ctx, sessionfsm.Event{Kind: sessionfsm.ProcessStarted})
				s.beginIO()
			}
		case sessionfsm.Reply:
			s.reply(eff.OK)
		case sessionfsm.SendSignal:
			err := s.signal(eff.Signal)
			if eff.OK {
				s.reply(err == nil)
			}
		case sessionfsm.StartTimer:
			s.timer = time.After(HangupGrace)
		case sessionfsm.CloseWrite:
			s.ch.CloseWrite()
		case sessionfsm.ReportExit:
			s.reportExit(eff.Exit)
		case sessionfsm.CloseChannel:
			s.ch.Close()
		case sessionfsm.StartDrainTimer:
			s.drainT = time.After(OutputDrainGrace)
		case sessionfsm.CloseOutput:
			s.closeOutput()
		case sessionfsm.Return:
		}
	}
}

func (s *server) reply(ok bool) {
	if s.cur != nil {
		s.cur.Reply(ok, nil)
		s.cur = nil
	}
}

// signal delivers a signal named without the SIG prefix.
func (s *server) signal(name string) error {
	if s.cmd == nil || s.cmd.Process == nil {
		return os.ErrProcessDone
	}
	sig := unix.SignalNum(signalPrefix + name)
	if sig == 0 {
		return fmt.Errorf("session: unknown signal %q", name)
	}
	// The command leads its own process group (Setpgid, or Setsid with a
	// pty): the signal reaches its descendants too.
	return unix.Kill(-s.cmd.Process.Pid, sig)
}

// closeOutput stops waiting for the output pipes to reach EOF: reads end
// once no data arrives for OutputIdle. A file without deadlines is
// closed.
func (s *server) closeOutput() {
	s.closing.Store(true)
	for _, f := range s.outputs {
		if f.SetReadDeadline(time.Now().Add(OutputIdle)) != nil {
			f.Close()
		}
	}
}

// handle answers one request; exec, shell and signal go through the
// machine.
func (s *server) handle(ctx context.Context, req *mux.Request) {
	body, err := channel.DecodeRequest(req.Kind, req.Params)
	if err != nil {
		s.log.Debug("bad request", "kind", req.Kind, "err", err)
		req.Reply(false, nil)
		return
	}
	switch b := body.(type) {
	case *channel.Env:
		if s.opts.AcceptEnv != nil && s.opts.AcceptEnv(b.Name) && strings.IndexByte(b.Name, '=') < 0 {
			s.env = append(s.env, b.Name+"="+b.Value)
			req.Reply(true, nil)
			return
		}
		s.log.Debug("env refused", "name", b.Name)
		req.Reply(false, nil)
	case *channel.Exec:
		s.cur = req
		if s.st.Phase == sessionfsm.Setup {
			s.command = b.Command
		}
		s.step(ctx, sessionfsm.Event{Kind: sessionfsm.StartRequested})
	case *channel.Shell:
		s.cur = req
		if s.st.Phase == sessionfsm.Setup {
			s.command = ""
		}
		s.step(ctx, sessionfsm.Event{Kind: sessionfsm.StartRequested})
	case *channel.Signal:
		s.cur = req
		s.step(ctx, sessionfsm.Event{Kind: sessionfsm.SignalRequested, Signal: b.Name})
	case *channel.PTY:
		if s.st.Phase != sessionfsm.Setup || s.pty != nil || b.Cols == 0 || b.Rows == 0 {
			req.Reply(false, nil)
			break
		}
		s.pty = b
		req.Reply(true, nil)
	case *channel.Winch:
		if s.ptmx == nil || b.Cols == 0 || b.Rows == 0 {
			req.Reply(false, nil)
			break
		}
		err := pty.Setsize(s.ptmx, winsize(b.Cols, b.Rows, b.XPixels, b.YPixels))
		req.Reply(err == nil, nil)
	case *channel.Subsystem:
		// Subsystems are not defined in v1.
		req.Reply(false, nil)
	default:
		// exit_status and exit_signal only travel server to client.
		req.Reply(false, nil)
	}
	s.reply(false) // a request the machine left unanswered
}

// shell returns the shell to run commands with.
func (s *server) shell() string {
	if s.opts.Shell != "" {
		return s.opts.Shell
	}
	if sh := os.Getenv(envShell); sh != "" {
		return sh
	}
	return DefaultShell
}

// home is the account's home directory: Home, else the process's $HOME.
func (s *server) home() string {
	if s.opts.Home != "" {
		return s.opts.Home
	}
	home, _ := os.UserHomeDir()
	return home
}

// workDir is the directory the command starts in: the account's home, or
// the root when that is not a directory the account can enter, as sshd
// does. It never comes from the daemon's own directory or $HOME, which an
// rc script start leaves at / and unset.
func (s *server) workDir() string {
	home := s.home()
	if home != "" {
		fi, err := os.Stat(home)
		if err == nil && !fi.IsDir() {
			err = syscall.ENOTDIR
		}
		if err == nil {
			err = unix.Access(home, unix.X_OK)
		}
		if err == nil {
			return home
		}
		s.log.Warn("cannot enter home directory; starting in "+RootDir, "home", home, "err", err)
	}
	return RootDir
}

// childEnv builds the child's environment: a fixed base plus accepted env
// requests and TERM for a pty.
func (s *server) childEnv() []string {
	home := s.home()
	path := os.Getenv(envPath)
	if path == "" {
		path = DefaultPath
	}
	env := []string{
		envHome + "=" + home,
		envUser + "=" + s.opts.User,
		envLogname + "=" + s.opts.User,
		envShell + "=" + s.shell(),
		envPath + "=" + path,
	}
	if s.pty != nil {
		env = append(env, term.EnvTerm+"="+s.pty.Term)
	}
	return append(env, s.env...)
}

// start launches the command (or the shell when command is empty) with its
// three standard streams on pipes: client data to stdin, stdout to data,
// stderr to extended data. ProcessExited and OutputDrained arrive as
// events.
func (s *server) start(ctx context.Context, command string) error {
	var cmd *exec.Cmd
	if command == "" {
		// A login shell, as sshd and login(1) start one: argv[0] is "-"
		// and the shell's base name, so it reads the account's profile.
		cmd = exec.Command(s.shell())
		cmd.Args[0] = LoginShellPrefix + filepath.Base(s.shell())
	} else {
		cmd = exec.Command(s.shell(), ShellCommandFlag, command)
	}
	cmd.Env = s.childEnv()
	cmd.Dir = s.workDir()
	if s.pty != nil {
		return s.startPTY(cmd, command)
	}
	var p [3][2]*os.File // stdin, stdout, stderr: read and write ends
	for i := range p {
		r, w, err := os.Pipe()
		if err != nil {
			closeAll(p[:i])
			return err
		}
		p[i] = [2]*os.File{r, w}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = p[0][0], p[1][1], p[2][1]
	// Its own process group, so hangup and signals reach descendants.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		closeAll(p[:])
		return err
	}
	// The child has its ends; ours are the other three.
	p[0][0].Close()
	p[1][1].Close()
	p[2][1].Close()
	s.log.Debug("started", "command", command, "pid", cmd.Process.Pid)
	s.cmd = cmd
	stdin, stdout, stderr := p[0][1], p[1][0], p[2][0]
	s.outputs = []*os.File{stdout, stderr}
	s.watch(cmd)
	s.beginIO = func() { s.copyIO(stdin, stdout, stderr) }
	return nil
}

// copyIO moves the command's streams to and from the channel. It starts
// after the exec or shell reply, so the reply precedes any output.
func (s *server) copyIO(stdin, stdout, stderr *os.File) {
	var out sync.WaitGroup
	out.Add(2)
	s.tasks.Add(3)
	go func() {
		defer s.tasks.Done()
		defer out.Done()
		s.drain(s.ch, stdout)
	}()
	go func() {
		defer s.tasks.Done()
		defer out.Done()
		s.drain(s.ch.Stderr(), stderr)
	}()
	go func() {
		defer s.tasks.Done()
		out.Wait()
		s.events <- sessionfsm.Event{Kind: sessionfsm.OutputDrained}
	}()
	s.tasks.Add(1)
	go func() {
		// Client stdin to the child; eof from the client closes the pipe.
		defer s.tasks.Done()
		io.Copy(stdin, s.ch)
		stdin.Close()
	}()
}

func winsize(cols, rows, x, y uint32) *pty.Winsize {
	return &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows), X: uint16(x), Y: uint16(y)}
}

// startPTY runs the command as the session leader of a new pseudo-terminal
// sized and configured from the pty request; output and input both travel
// as channel data.
func (s *server) startPTY(cmd *exec.Cmd, command string) error {
	ptmx, tty, err := pty.Open()
	if err != nil {
		return err
	}
	if err := pty.Setsize(ptmx, winsize(s.pty.Cols, s.pty.Rows, s.pty.XPixels, s.pty.YPixels)); err != nil {
		ptmx.Close()
		tty.Close()
		return err
	}
	if len(s.pty.Modes) > 0 {
		if err := term.ApplyModes(int(tty.Fd()), term.Modes(s.pty.Modes)); err != nil {
			s.log.Debug("terminal modes", "err", err)
		}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		ptmx.Close()
		tty.Close()
		return err
	}
	tty.Close()
	s.log.Debug("started on pty", "command", command, "pid", cmd.Process.Pid, "term", s.pty.Term)
	s.cmd = cmd
	s.ptmx = ptmx
	s.outputs = []*os.File{ptmx}
	s.watch(cmd)
	s.beginIO = func() {
		if s.pty.EchoAck {
			s.beginEchoIO(ptmx)
			return
		}
		s.tasks.Add(2)
		go func() {
			// Client data to the terminal.
			defer s.tasks.Done()
			io.Copy(ptmx, s.ch)
		}()
		go func() {
			// Terminal output to the client; the read fails (EIO or EOF)
			// once the child and everything holding the slave have gone.
			defer s.tasks.Done()
			s.drain(s.ch, ptmx)
			s.events <- sessionfsm.Event{Kind: sessionfsm.OutputDrained}
		}()
	}
	return nil
}

// watch reports the command's exit as an event.
func (s *server) watch(cmd *exec.Cmd) {
	s.tasks.Add(1)
	go func() {
		defer s.tasks.Done()
		cmd.Wait()
		s.events <- sessionfsm.Event{Kind: sessionfsm.ProcessExited, Exit: exitOf(cmd.ProcessState)}
	}()
}

// drain copies the command's output to the channel until EOF and, once
// the channel will take no more, keeps reading so the command never blocks
// on a full pipe. After closeOutput each read that brings data extends the
// deadline by OutputIdle, so output ends at the first pause.
func (s *server) drain(w io.Writer, f *os.File) {
	buf := make([]byte, drainBuffer)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				w = io.Discard
			}
			if s.closing.Load() {
				f.SetReadDeadline(time.Now().Add(OutputIdle))
			}
		}
		if err != nil {
			return
		}
	}
}

func closeAll(ps [][2]*os.File) {
	for _, p := range ps {
		for _, f := range p {
			if f != nil {
				f.Close()
			}
		}
	}
}

// exitOf is the wire form of how a process ended.
func exitOf(ps *os.ProcessState) sessionfsm.Exit {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return sessionfsm.Exit{Signal: signalName(ws.Signal()), CoreDumped: ws.CoreDump()}
	}
	return sessionfsm.Exit{Status: uint32(ps.ExitCode())}
}

// reportExit sends exit_status or exit_signal and reports ExitAcked when
// the client answers or the wait ends.
func (s *server) reportExit(x sessionfsm.Exit) {
	var body channel.Body = &channel.ExitStatus{Status: x.Status}
	if x.Signal != "" {
		body = &channel.ExitSignal{Signal: x.Signal, CoreDumped: x.CoreDumped}
	}
	s.log.Debug("exited", "status", x.String())
	params, err := channel.EncodeRequest(body)
	if err != nil {
		s.events <- sessionfsm.Event{Kind: sessionfsm.ExitAcked}
		return
	}
	s.tasks.Add(1)
	go func() {
		defer s.tasks.Done()
		ctx, cancel := context.WithTimeout(context.Background(), HangupGrace)
		defer cancel()
		s.ch.Request(ctx, body.RequestKind(), params)
		s.events <- sessionfsm.Event{Kind: sessionfsm.ExitAcked}
	}()
}

// signalName is the wire spelling of a signal: Go's name without SIG.
func signalName(sig syscall.Signal) string {
	return strings.TrimPrefix(unix.SignalName(sig), signalPrefix)
}

// beginEchoIO is the pty copying with echo_ack markers (phase 5b).
func (s *server) beginEchoIO(ptmx *os.File) {
	a := newEchoAcker(s.ch)
	s.tasks.Add(3)
	go func() {
		defer s.tasks.Done()
		a.copyInput(ptmx)
	}()
	go func() {
		defer s.tasks.Done()
		a.run()
	}()
	go func() {
		defer s.tasks.Done()
		s.drain(a, ptmx)
		s.events <- sessionfsm.Event{Kind: sessionfsm.OutputDrained}
	}()
}
