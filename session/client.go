package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/sessionfsm"
)

// Request is what the client asks of the remote session.
type Request struct {
	// Command is the exec string; empty asks for the login shell.
	Command string
	// Env is sent as env requests before exec; refused names are reported
	// under debug logging and otherwise ignored, as ssh does.
	Env []channel.Env
	// PTY, when set, is requested before exec or shell; a refusal is an
	// error (ErrRefused). With a pty the remote's output all arrives as
	// data and Stdio.Stderr is unused.
	PTY *channel.PTY
	// Resize delivers terminal size changes to forward as winch requests
	// while the command runs; nil forwards none.
	Resize <-chan channel.Winch
	// Predict, with a PTY and a mode other than predict.Never, turns on
	// predictive local echo (phase 5b): the PTY request asks for echo_ack
	// markers and Stdout gets the server's output with the predictions
	// drawn over it. Nil passes output through untouched; any mode,
	// Never included, also runs the heartbeat: the "last contact" banner
	// and Roam. Never draws nothing else.
	Predict *predict.Mode
	// Roam, when set, moves the connection to a new local socket (QUIC
	// migration); a predicting session calls it when the server has been
	// silent for PortHopInterval.
	Roam func(context.Context) error
	// LateNote, when set, follows "Last contact N seconds ago" on the
	// banner: what a session whose connection cannot roam tells the user
	// about getting back.
	LateNote string
	// portHop, when not zero, replaces PortHopInterval (tests).
	portHop time.Duration
}

// hop is the silence after which, and the interval at which, the
// heartbeat calls Roam.
func (r *Request) hop() time.Duration {
	if r.portHop != 0 {
		return r.portHop
	}
	return PortHopInterval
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
// If ctx ends while the command runs, Run closes the channel and returns
// ctx.Err() at once. A goroutine copying stdio.Stdin that is blocked in
// Read stays until that Read returns (for os.Stdin: input or process
// exit); its next Write fails and it ends.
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
	var pt *predict.Terminal
	if req.PTY != nil && req.Predict != nil && stdio.Stdout != nil {
		pty := *req.PTY
		pty.EchoAck = *req.Predict != predict.Never
		req.PTY = &pty
		pt = predict.NewTerminal(stdio.Stdout, int(pty.Cols), int(pty.Rows), *req.Predict)
		pt.SetLateNote(req.LateNote)
	}
	if req.PTY != nil {
		p, err := channel.EncodeRequest(req.PTY)
		if err != nil {
			return ExitNoStatus, err
		}
		ok, _, err := ch.Request(ctx, channel.RequestPTY, p)
		if err != nil {
			return ExitNoStatus, err
		}
		if !ok {
			return ExitNoStatus, fmt.Errorf("%w: %s", ErrRefused, channel.RequestPTY)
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
		switch {
		case pt != nil:
			copyPredicted(pt, ch)
		case stdio.Stdout != nil:
			io.Copy(stdio.Stdout, ch)
		default:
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
			if pt != nil {
				copyInput(pt, ch, stdio.Stdin)
			} else {
				io.Copy(ch, stdio.Stdin)
			}
			ch.CloseWrite()
		}()
	} else {
		ch.CloseWrite()
	}

	if req.Resize != nil {
		go func() {
			for w := range req.Resize {
				if pt != nil {
					pt.Resize(int(w.Cols), int(w.Rows))
				}
				p, err := channel.EncodeRequest(&w)
				if err != nil {
					continue
				}
				if _, _, err := ch.Request(ctx, channel.RequestWinch, p); err != nil {
					return
				}
			}
		}()
	}

	if pt != nil {
		stop := make(chan struct{})
		defer close(stop)
		go heartbeat(ctx, m, pt, req.Roam, req.hop(), log, stop)
		defer pt.Restore()
	}
	drained := make(chan struct{})
	go func() {
		out.Wait()
		close(drained)
	}()
	return wait(ctx, ch, drained, log)
}

// wait steps a sessionfsm.Client on the channel's requests, its close and
// the end of its output, and returns the exit code once the channel has
// closed and every byte of output was read.
func wait(ctx context.Context, ch mux.Channel, drained <-chan struct{}, log *slog.Logger) (int, error) {
	var c sessionfsm.Client
	reqs := ch.Requests()
	for {
		var e sessionfsm.Event
		var cur *mux.Request
		select {
		case r, ok := <-reqs:
			if !ok {
				// The channel is done on both sides.
				reqs = nil
				e.Kind = sessionfsm.PeerClosed
				break
			}
			b, err := channel.DecodeRequest(r.Kind, r.Params)
			if err != nil {
				r.Reply(false, nil)
				continue
			}
			switch b := b.(type) {
			case *channel.ExitStatus:
				e = sessionfsm.Event{Kind: sessionfsm.ExitReported, Exit: sessionfsm.Exit{Status: b.Status}}
			case *channel.ExitSignal:
				log.Debug("remote command died from signal", "signal", b.Signal, "core", b.CoreDumped)
				e = sessionfsm.Event{Kind: sessionfsm.ExitReported, Exit: sessionfsm.Exit{Signal: b.Signal, CoreDumped: b.CoreDumped}}
			default:
				r.Reply(false, nil)
				continue
			}
			cur = r
		case <-drained:
			drained = nil
			e.Kind = sessionfsm.OutputDrained
		case <-ctx.Done():
			e.Kind = sessionfsm.Cancelled
		}
		var effs []sessionfsm.Effect
		c, effs = c.Step(e)
		for _, eff := range effs {
			switch eff.Kind {
			case sessionfsm.Reply:
				if cur != nil {
					cur.Reply(eff.OK, nil)
				}
			case sessionfsm.CloseChannel:
				// Local close: readers see EOF, so the output copiers end,
				// and the stdin copier's next write fails.
				ch.Close()
			case sessionfsm.Return:
				if e.Kind == sessionfsm.Cancelled {
					return ExitNoStatus, ctx.Err()
				}
				if !eff.OK {
					return ExitNoStatus, ErrNoExitStatus
				}
				return exitCode(eff.Exit), nil
			}
		}
	}
}

// exitCode is the local exit code for a remote exit: the status, or
// ExitSignalBase plus the signal number.
func exitCode(x sessionfsm.Exit) int {
	if x.Signal != "" {
		return ExitSignalBase + int(unix.SignalNum(signalPrefix+x.Signal))
	}
	return int(x.Status)
}
