package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
)

// ServerOptions configures Serve.
type ServerOptions struct {
	// User is the account the session runs as (this phase: the server's
	// own); it fills USER and LOGNAME.
	User string
	// Home fills HOME; empty uses the process's.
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

type server struct {
	ch   mux.Channel
	opts ServerOptions
	log  *slog.Logger
	env  []string

	cmd      *exec.Cmd
	exited   chan struct{} // closed when the command and its output are done
	exitFn   func()
	exitOnce sync.Once
}

func (s *server) run(ctx context.Context) error {
	defer s.ch.Close()
	var exitCh chan struct{}
	for {
		var req *mux.Request
		var ok bool
		select {
		case req, ok = <-s.ch.Requests():
		case <-exitCh:
			return s.finish()
		case <-ctx.Done():
			s.hangup()
			return ctx.Err()
		}
		if !ok {
			// The client closed the channel.
			if s.cmd != nil {
				s.hangup()
				<-s.exited
			}
			return nil
		}
		if err := s.handle(ctx, req); err != nil {
			return err
		}
		if s.cmd != nil && exitCh == nil {
			exitCh = s.exited
		}
	}
}

// handle answers one request.
func (s *server) handle(ctx context.Context, req *mux.Request) error {
	body, err := channel.DecodeRequest(req.Kind, req.Params)
	if err != nil {
		s.log.Debug("bad request", "kind", req.Kind, "err", err)
		return req.Reply(false, nil)
	}
	switch b := body.(type) {
	case *channel.Env:
		if s.opts.AcceptEnv != nil && s.opts.AcceptEnv(b.Name) && strings.IndexByte(b.Name, '=') < 0 {
			s.env = append(s.env, b.Name+"="+b.Value)
			return req.Reply(true, nil)
		}
		s.log.Debug("env refused", "name", b.Name)
		return req.Reply(false, nil)
	case *channel.Exec:
		if s.cmd != nil {
			return req.Reply(false, nil)
		}
		if err := s.start(ctx, b.Command); err != nil {
			s.log.Warn("exec failed", "err", err)
			return req.Reply(false, nil)
		}
		return req.Reply(true, nil)
	case *channel.Shell:
		if s.cmd != nil {
			return req.Reply(false, nil)
		}
		if err := s.start(ctx, ""); err != nil {
			s.log.Warn("shell failed", "err", err)
			return req.Reply(false, nil)
		}
		return req.Reply(true, nil)
	case *channel.Signal:
		if s.cmd == nil || s.cmd.Process == nil {
			return req.Reply(false, nil)
		}
		sig := unix.SignalNum(signalPrefix + b.Name)
		if sig == 0 {
			return req.Reply(false, nil)
		}
		err := s.cmd.Process.Signal(sig)
		return req.Reply(err == nil, nil)
	case *channel.PTY, *channel.Winch, *channel.Subsystem:
		// Phase 2b (pty, winch); subsystems are not defined in v1.
		return req.Reply(false, nil)
	default:
		// exit_status and exit_signal only travel server to client.
		return req.Reply(false, nil)
	}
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

// childEnv builds the child's environment: a fixed base plus accepted env
// requests.
func (s *server) childEnv() []string {
	home := s.opts.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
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
	return append(env, s.env...)
}

// start launches the command (or the shell when command is empty) with its
// three standard streams piped to the channel.
func (s *server) start(ctx context.Context, command string) error {
	var cmd *exec.Cmd
	if command == "" {
		cmd = exec.Command(s.shell())
	} else {
		cmd = exec.Command(s.shell(), ShellCommandFlag, command)
	}
	cmd.Env = s.childEnv()
	cmd.Dir, _ = os.UserHomeDir()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.log.Debug("started", "command", command, "pid", cmd.Process.Pid)
	s.cmd = cmd
	s.exited = make(chan struct{})
	var out sync.WaitGroup
	out.Add(2)
	go func() {
		defer out.Done()
		io.Copy(s.ch, stdout)
	}()
	go func() {
		defer out.Done()
		io.Copy(s.ch.Stderr(), stderr)
	}()
	go func() {
		// Client stdin to the child; eof from the client closes the pipe.
		io.Copy(stdin, s.ch)
		stdin.Close()
	}()
	go func() {
		out.Wait()
		cmd.Wait()
		close(s.exited)
	}()
	return nil
}

// hangup asks the child to stop when the client is gone.
func (s *server) hangup() {
	if s.cmd == nil || s.cmd.Process == nil {
		return
	}
	s.cmd.Process.Signal(syscall.SIGHUP)
	select {
	case <-s.exited:
	case <-time.After(HangupGrace):
		s.cmd.Process.Kill()
	}
}

// finish reports the exit and ends the channel.
func (s *server) finish() error {
	s.ch.CloseWrite()
	ctx, cancel := context.WithTimeout(context.Background(), HangupGrace)
	defer cancel()
	ps := s.cmd.ProcessState
	var body channel.Body
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		body = &channel.ExitSignal{Signal: signalName(ws.Signal()), CoreDumped: ws.CoreDump()}
	} else {
		body = &channel.ExitStatus{Status: uint32(ps.ExitCode())}
	}
	params, err := channel.EncodeRequest(body)
	if err != nil {
		return err
	}
	s.log.Debug("exited", "status", fmt.Sprint(body))
	if _, _, err := s.ch.Request(ctx, body.RequestKind(), params); err != nil && !errors.Is(err, mux.ErrClosed) {
		return err
	}
	return nil
}

// signalName is the wire spelling of a signal: Go's name without SIG.
func signalName(sig syscall.Signal) string {
	return strings.TrimPrefix(unix.SignalName(sig), signalPrefix)
}
