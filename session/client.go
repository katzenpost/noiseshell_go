package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
)

// Request is what the client asks of the remote session.
type Request struct {
	// Command is the exec string; empty asks for the login shell.
	Command string
	// Env is sent as env requests before exec; refused names are reported
	// under debug logging and otherwise ignored, as ssh does.
	Env []channel.Env
}

// Errors of Run.
var (
	// ErrRefused: the remote answered exec or shell with failure.
	ErrRefused = errors.New("session: remote refused to start the command")
	// ErrNoExitStatus: the channel ended without exit_status or exit_signal.
	ErrNoExitStatus = errors.New("session: connection closed before the remote reported an exit status")
)

// Stdio is the three streams Run connects to the channel. Stdin may be nil.
type Stdio struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Run executes req on m and returns the remote exit code: the exit_status,
// or ExitSignalBase plus the signal number for exit_signal. The error is
// ErrNoExitStatus (with ExitNoStatus) when the channel ended first.
func Run(ctx context.Context, m mux.Mux, req Request, stdio Stdio, log *slog.Logger) (int, error) {
	log = logger(log)
	ch, err := m.Open(ctx, channel.TypeSession, nil)
	if err != nil {
		return ExitNoStatus, err
	}
	defer ch.Close()
	for _, e := range req.Env {
		p, err := channel.EncodeRequest(&e)
		if err != nil {
			return ExitNoStatus, err
		}
		ok, _, err := ch.Request(ctx, channel.RequestEnv, p)
		if err != nil {
			return ExitNoStatus, err
		}
		if !ok {
			log.Debug("env refused by server", "name", e.Name)
		}
	}
	var body channel.Body = &channel.Shell{}
	if req.Command != "" {
		body = &channel.Exec{Command: req.Command}
	}
	p, err := channel.EncodeRequest(body)
	if err != nil {
		return ExitNoStatus, err
	}
	ok, _, err := ch.Request(ctx, body.RequestKind(), p)
	if err != nil {
		return ExitNoStatus, err
	}
	if !ok {
		return ExitNoStatus, fmt.Errorf("%w: %s", ErrRefused, body.RequestKind())
	}

	var out sync.WaitGroup
	out.Add(2)
	go func() {
		defer out.Done()
		if stdio.Stdout != nil {
			io.Copy(stdio.Stdout, ch)
		} else {
			io.Copy(io.Discard, ch)
		}
	}()
	go func() {
		defer out.Done()
		if stdio.Stderr != nil {
			io.Copy(stdio.Stderr, ch.Stderr())
		} else {
			io.Copy(io.Discard, ch.Stderr())
		}
	}()
	if stdio.Stdin != nil {
		go func() {
			// Local stdin EOF is eof on the channel; the reverse direction
			// stays open.
			io.Copy(ch, stdio.Stdin)
			ch.CloseWrite()
		}()
	} else {
		ch.CloseWrite()
	}

	code, got := ExitNoStatus, false
	for r := range ch.Requests() {
		b, err := channel.DecodeRequest(r.Kind, r.Params)
		if err != nil {
			r.Reply(false, nil)
			continue
		}
		switch b := b.(type) {
		case *channel.ExitStatus:
			code, got = int(b.Status), true
			r.Reply(true, nil)
		case *channel.ExitSignal:
			code, got = ExitSignalBase+int(unix.SignalNum(signalPrefix+b.Signal)), true
			log.Debug("remote command died from signal", "signal", b.Signal, "core", b.CoreDumped)
			r.Reply(true, nil)
		default:
			r.Reply(false, nil)
		}
	}
	// Requests closed: the channel is done on both sides; drain the
	// output that arrived before it.
	out.Wait()
	if !got {
		return ExitNoStatus, ErrNoExitStatus
	}
	return code, nil
}
