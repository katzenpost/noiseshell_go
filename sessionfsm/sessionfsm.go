// Package sessionfsm is the lifecycle of one session channel as pure state
// machines: Server for the side that runs the command (start, signals,
// output drained, exit reported, SIGHUP then SIGKILL when the client goes
// away) and Client for the side that waits for the exit status.
//
// Like chanfsm it does no I/O, starts no goroutines and takes no locks:
// the session package turns process and channel callbacks into Events,
// steps the machine and executes the Effects it returns, in order. It is
// a Go implementation detail, not a cross-language specification.
package sessionfsm

import (
	"fmt"
)

// Exit is how the command ended: a status, or the signal that killed it.
type Exit struct {
	Status     uint32
	Signal     string // without SIG; empty for a normal exit
	CoreDumped bool
}

// String implements fmt.Stringer.
func (x Exit) String() string {
	if x.Signal != "" {
		return "signal " + x.Signal
	}
	return fmt.Sprintf("status %d", x.Status)
}

// Phase is where the server session is.
type Phase uint8

// Server phases. The zero Server is Setup.
const (
	// Setup: env and pty requests may arrive; no command yet.
	Setup Phase = iota
	// Starting: StartProcess was emitted; the adapter reports the result.
	Starting
	// Running: the command runs, or has exited with output still
	// draining.
	Running
	// Reporting: output drained and the command exited; eof and the exit
	// report went out and we wait for the client's reply.
	Reporting
	// Hangup: the client is gone while the command runs: SIGHUP went out,
	// SIGKILL follows after the grace period.
	Hangup
	// Done: the channel is closed; the session is over.
	Done
)

var phaseNames = [...]string{"setup", "starting", "running", "reporting", "hangup", "done"}

// String implements fmt.Stringer.
func (p Phase) String() string {
	if int(p) < len(phaseNames) {
		return phaseNames[p]
	}
	return fmt.Sprintf("phase(%d)", uint8(p))
}

// EventKind names a normalized event.
type EventKind uint8

// Events.
const (
	// StartRequested: an exec or shell request (Server).
	StartRequested EventKind = iota + 1
	// ProcessStarted and StartFailed answer StartProcess (Server).
	ProcessStarted
	StartFailed
	// SignalRequested: a signal request, Event.Signal (Server).
	SignalRequested
	// ProcessExited: the command ended, Event.Exit (Server).
	ProcessExited
	// OutputDrained: the command's stdout and stderr reached EOF and every
	// byte was written to the channel (Server); or the channel's data and
	// stderr were read to EOF (Client).
	OutputDrained
	// ExitAcked: the client answered the exit report, or the wait for it
	// ended (Server).
	ExitAcked
	// PeerClosed: the channel closed under us (both).
	PeerClosed
	// Cancelled: the context ended (Server: the server's; Client: Run's).
	Cancelled
	// HangupTimeout: the grace period after SIGHUP is over (Server).
	HangupTimeout
	// ExitReported: an exit_status or exit_signal request, Event.Exit
	// (Client).
	ExitReported
	// DrainTimeout: the output drain grace after the exit is over
	// (Server).
	DrainTimeout

	numEventKinds = int(DrainTimeout)
)

var eventNames = [...]string{"", "StartRequested", "ProcessStarted", "StartFailed", "SignalRequested", "ProcessExited", "OutputDrained", "ExitAcked", "PeerClosed", "Cancelled", "HangupTimeout", "ExitReported", "DrainTimeout"}

// String implements fmt.Stringer.
func (k EventKind) String() string {
	if k > 0 && int(k) < len(eventNames) {
		return eventNames[k]
	}
	return fmt.Sprintf("event(%d)", uint8(k))
}

// EventKinds lists every event kind, for exhaustive tests.
func EventKinds() []EventKind {
	ks := make([]EventKind, 0, numEventKinds)
	for k := EventKind(1); int(k) <= numEventKinds; k++ {
		ks = append(ks, k)
	}
	return ks
}

// Event is one normalized input.
type Event struct {
	Kind   EventKind
	Signal string // SignalRequested
	Exit   Exit   // ProcessExited, ExitReported
}

// EffectKind names an output the adapter must carry out.
type EffectKind uint8

// Effects, executed in order.
const (
	// StartProcess: start the command; report ProcessStarted or
	// StartFailed.
	StartProcess EffectKind = iota + 1
	// Reply: answer the request being handled with Effect.OK.
	Reply
	// SendSignal: signal the command with Effect.Signal; if Effect.OK is
	// set, answer the request being handled with the outcome.
	SendSignal
	// StartTimer: report HangupTimeout after the hangup grace period.
	StartTimer
	// CloseWrite: send eof on the channel (all output is through).
	CloseWrite
	// ReportExit: send exit_status or exit_signal for Effect.Exit and
	// report ExitAcked when it is answered or abandoned.
	ReportExit
	// CloseChannel: close the channel.
	CloseChannel
	// Return: the session is over (Client: with Effect.Exit if
	// Effect.OK, else without an exit status).
	Return
	// StartDrainTimer: report DrainTimeout after the output drain grace.
	// The command exited but something (a background descendant) may
	// hold its output open.
	StartDrainTimer
	// CloseOutput: stop waiting for the output to end: take what is
	// buffered and whatever keeps arriving without a pause, then treat
	// the output as ended, so OutputDrained follows.
	CloseOutput
)

var effectNames = [...]string{"", "start", "reply", "signal", "timer", "closewrite", "report", "close", "return", "draintimer", "closeoutput"}

// Effect is one output.
type Effect struct {
	Kind   EffectKind
	OK     bool
	Signal string
	Exit   Exit
}

// String renders an effect compactly, e.g. signal(HUP).
func (e Effect) String() string {
	n := effectNames[e.Kind]
	switch e.Kind {
	case Reply:
		return fmt.Sprintf("%s(%v)", n, e.OK)
	case SendSignal:
		if e.OK {
			return n + "(" + e.Signal + ",reply)"
		}
		return n + "(" + e.Signal + ")"
	case ReportExit:
		return n + "(" + e.Exit.String() + ")"
	case Return:
		if !e.OK {
			return n
		}
		return n + "(" + e.Exit.String() + ")"
	}
	return n
}

// Signal names used on peer loss.
const (
	SignalHangup = "HUP"
	SignalKill   = "KILL"
)

// Server is the lifecycle of the session's command. The zero value is
// Setup. Step never modifies its receiver.
type Server struct {
	Phase   Phase
	Exited  bool
	Drained bool
	Exit    Exit
	// KillSent: SIGKILL followed the hangup.
	KillSent bool
}

// String renders the state for test failures.
func (s Server) String() string {
	out := s.Phase.String()
	if s.Exited {
		out += " exited(" + s.Exit.String() + ")"
	}
	if s.Drained {
		out += " drained"
	}
	if s.KillSent {
		out += " killed"
	}
	return out
}

func closeDone(s Server, effs []Effect) (Server, []Effect) {
	s.Phase = Done
	return s, append(effs, Effect{Kind: CloseChannel}, Effect{Kind: Return})
}

// Step applies one event and returns the next state and the effects.
func (s Server) Step(e Event) (Server, []Effect) {
	if s.Phase == Done {
		if e.Kind == StartRequested || e.Kind == SignalRequested {
			return s, []Effect{{Kind: Reply}}
		}
		return s, nil
	}
	switch e.Kind {
	case StartRequested:
		if s.Phase != Setup {
			return s, []Effect{{Kind: Reply}}
		}
		s.Phase = Starting
		return s, []Effect{{Kind: StartProcess}}
	case ProcessStarted:
		if s.Phase != Starting {
			return s, nil
		}
		s.Phase = Running
		return s, []Effect{{Kind: Reply, OK: true}}
	case StartFailed:
		if s.Phase != Starting {
			return s, nil
		}
		s.Phase = Setup
		return s, []Effect{{Kind: Reply}}
	case SignalRequested:
		if s.Phase != Running || s.Exited {
			return s, []Effect{{Kind: Reply}}
		}
		return s, []Effect{{Kind: SendSignal, Signal: e.Signal, OK: true}}
	case ProcessExited:
		if s.Exited || (s.Phase != Running && s.Phase != Hangup) {
			return s, nil
		}
		s.Exited, s.Exit = true, e.Exit
		if s.Phase == Running && !s.Drained {
			return s, []Effect{{Kind: StartDrainTimer}}
		}
		return s.settle()
	case DrainTimeout:
		if s.Phase != Running || !s.Exited || s.Drained {
			return s, nil
		}
		return s, []Effect{{Kind: CloseOutput}}
	case OutputDrained:
		if s.Drained || (s.Phase != Running && s.Phase != Hangup) {
			return s, nil
		}
		s.Drained = true
		return s.settle()
	case ExitAcked:
		if s.Phase != Reporting {
			return s, nil
		}
		return closeDone(s, nil)
	case PeerClosed, Cancelled:
		switch s.Phase {
		case Running:
			if s.Exited {
				// Nobody to report to; nothing left to stop.
				return closeDone(s, nil)
			}
			s.Phase = Hangup
			return s, []Effect{{Kind: SendSignal, Signal: SignalHangup}, {Kind: StartTimer}}
		case Hangup:
			return s, nil
		}
		// Setup, Starting (the start's outcome no longer matters: the
		// adapter stops what it started), Reporting.
		return closeDone(s, nil)
	case HangupTimeout:
		if s.Phase != Hangup || s.Exited || s.KillSent {
			return s, nil
		}
		s.KillSent = true
		return s, []Effect{{Kind: SendSignal, Signal: SignalKill}}
	}
	return s, nil
}

// settle moves on once the command exited and its output drained: eof,
// then the exit report (Running); or straight to close (Hangup, where
// output is not waited for once the command is gone).
func (s Server) settle() (Server, []Effect) {
	switch {
	case s.Phase == Hangup && s.Exited:
		return closeDone(s, nil)
	case s.Phase == Running && s.Exited && s.Drained:
		s.Phase = Reporting
		return s, []Effect{{Kind: CloseWrite}, {Kind: ReportExit, Exit: s.Exit}}
	}
	return s, nil
}

// Client is the waiting side of a session: it returns once the channel
// closed and the output was read to the end, with the exit status if one
// came. The zero value is waiting.
type Client struct {
	Got     bool
	Exit    Exit
	Drained bool
	Closed  bool
	Done    bool
}

// String renders the state for test failures.
func (c Client) String() string {
	out := "client"
	if c.Got {
		out += " exit(" + c.Exit.String() + ")"
	}
	if c.Drained {
		out += " drained"
	}
	if c.Closed {
		out += " closed"
	}
	if c.Done {
		out += " done"
	}
	return out
}

// Step applies one event and returns the next state and the effects.
func (c Client) Step(e Event) (Client, []Effect) {
	if c.Done {
		if e.Kind == ExitReported {
			return c, []Effect{{Kind: Reply}}
		}
		return c, nil
	}
	var effs []Effect
	switch e.Kind {
	case ExitReported:
		if c.Got || c.Closed {
			// One exit per session.
			return c, []Effect{{Kind: Reply}}
		}
		c.Got, c.Exit = true, e.Exit
		effs = append(effs, Effect{Kind: Reply, OK: true})
	case OutputDrained:
		c.Drained = true
	case PeerClosed:
		c.Closed = true
	case Cancelled:
		// The caller gave up: close the channel and return now, without
		// waiting for the output or the exit status.
		c.Done = true
		return c, []Effect{{Kind: CloseChannel}, {Kind: Return, OK: c.Got, Exit: c.Exit}}
	default:
		return c, nil
	}
	if c.Drained && c.Closed {
		c.Done = true
		effs = append(effs, Effect{Kind: Return, OK: c.Got, Exit: c.Exit})
	}
	return c, effs
}
