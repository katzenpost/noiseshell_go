package sessionfsm

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func event(k EventKind) Event {
	return Event{Kind: k, Signal: "INT", Exit: Exit{Status: 3}}
}

func render(s interface{ String() string }, effs []Effect) string {
	parts := make([]string, 0, len(effs))
	for _, e := range effs {
		parts = append(parts, e.String())
	}
	return s.String() + "|" + strings.Join(parts, " ")
}

func server(kinds ...EventKind) Server {
	var s Server
	for _, k := range kinds {
		s, _ = s.Step(event(k))
	}
	return s
}

// serverMatrix gives, per state, every event that does something; every
// other event must leave the state alone and do nothing.
var serverMatrix = []struct {
	name  string
	build []EventKind
	want  map[EventKind]string
}{
	{"setup", nil, map[EventKind]string{
		StartRequested:  "starting|start",
		SignalRequested: "setup|reply(false)",
		PeerClosed:      "done|close return",
		Cancelled:       "done|close return",
	}},
	{"starting", []EventKind{StartRequested}, map[EventKind]string{
		StartRequested:  "starting|reply(false)",
		ProcessStarted:  "running|reply(true)",
		StartFailed:     "setup|reply(false)",
		SignalRequested: "starting|reply(false)",
		PeerClosed:      "done|close return",
		Cancelled:       "done|close return",
	}},
	{"running", []EventKind{StartRequested, ProcessStarted}, map[EventKind]string{
		StartRequested:  "running|reply(false)",
		SignalRequested: "running|signal(INT,reply)",
		ProcessExited:   "running exited(status 3)|draintimer",
		OutputDrained:   "running drained|",
		PeerClosed:      "hangup|signal(HUP) timer",
		Cancelled:       "hangup|signal(HUP) timer",
	}},
	{"running exited", []EventKind{StartRequested, ProcessStarted, ProcessExited}, map[EventKind]string{
		StartRequested:  "running exited(status 3)|reply(false)",
		SignalRequested: "running exited(status 3)|reply(false)",
		OutputDrained:   "reporting exited(status 3) drained|closewrite report(status 3)",
		DrainTimeout:    "running exited(status 3)|closeoutput",
		PeerClosed:      "done exited(status 3)|close return",
		Cancelled:       "done exited(status 3)|close return",
	}},
	{"running drained", []EventKind{StartRequested, ProcessStarted, OutputDrained}, map[EventKind]string{
		StartRequested:  "running drained|reply(false)",
		SignalRequested: "running drained|signal(INT,reply)",
		ProcessExited:   "reporting exited(status 3) drained|closewrite report(status 3)",
		PeerClosed:      "hangup drained|signal(HUP) timer",
		Cancelled:       "hangup drained|signal(HUP) timer",
	}},
	{"reporting", []EventKind{StartRequested, ProcessStarted, OutputDrained, ProcessExited}, map[EventKind]string{
		StartRequested:  "reporting exited(status 3) drained|reply(false)",
		SignalRequested: "reporting exited(status 3) drained|reply(false)",
		ExitAcked:       "done exited(status 3) drained|close return",
		PeerClosed:      "done exited(status 3) drained|close return",
		Cancelled:       "done exited(status 3) drained|close return",
	}},
	{"hangup", []EventKind{StartRequested, ProcessStarted, PeerClosed}, map[EventKind]string{
		StartRequested:  "hangup|reply(false)",
		SignalRequested: "hangup|reply(false)",
		ProcessExited:   "done exited(status 3)|close return",
		OutputDrained:   "hangup drained|",
		HangupTimeout:   "hangup killed|signal(KILL)",
	}},
	{"hangup killed", []EventKind{StartRequested, ProcessStarted, PeerClosed, HangupTimeout}, map[EventKind]string{
		StartRequested:  "hangup killed|reply(false)",
		SignalRequested: "hangup killed|reply(false)",
		ProcessExited:   "done exited(status 3) killed|close return",
		OutputDrained:   "hangup drained killed|",
	}},
	{"done", []EventKind{PeerClosed}, map[EventKind]string{
		StartRequested:  "done|reply(false)",
		SignalRequested: "done|reply(false)",
	}},
}

func TestServerMatrix(t *testing.T) {
	for _, row := range serverMatrix {
		s0 := server(row.build...)
		for _, k := range EventKinds() {
			s1, effs := s0.Step(event(k))
			got := render(s1, effs)
			want, ok := row.want[k]
			if !ok {
				want = s0.String() + "|"
			}
			if got != want {
				t.Errorf("%s + %v: got %q, want %q", row.name, k, got, want)
			}
		}
	}
}

// TestServerInvariants walks random event sequences: eof comes before the
// exit report, which comes only after the exit and the drain; nothing
// follows close; SIGKILL only after SIGHUP and the timer; close once.
func TestServerInvariants(t *testing.T) {
	kinds := EventKinds()
	for range 20000 {
		var s Server
		var exited, drained, eof, reported, closed, hup, timer bool
		for range 14 {
			e := event(kinds[rand.IntN(len(kinds))])
			prev := s
			var effs []Effect
			s, effs = s.Step(e)
			switch e.Kind {
			case ProcessExited:
				exited = exited || prev.Phase == Running || prev.Phase == Hangup
			case OutputDrained:
				drained = drained || prev.Phase == Running || prev.Phase == Hangup
			}
			for _, f := range effs {
				if closed && f.Kind != Reply && f.Kind != Return {
					t.Fatalf("%v after close (from %v on %v)", f, prev, e.Kind)
				}
				switch f.Kind {
				case CloseWrite:
					if !exited || !drained || eof {
						t.Fatalf("eof early or twice (from %v on %v)", prev, e.Kind)
					}
					eof = true
				case ReportExit:
					if !eof || reported {
						t.Fatalf("exit report before eof or twice (from %v)", prev)
					}
					reported = true
				case CloseChannel:
					closed = true
				case SendSignal:
					switch f.Signal {
					case SignalHangup:
						hup = true
					case SignalKill:
						if !hup || !timer {
							t.Fatalf("SIGKILL without SIGHUP and the grace period")
						}
					}
				case StartTimer:
					timer = true
				}
			}
		}
	}
}

func TestClient(t *testing.T) {
	exit := Event{Kind: ExitReported, Exit: Exit{Signal: "TERM"}}
	for _, tc := range []struct {
		name string
		evs  []Event
		want string
	}{
		{"exit, drain, close", []Event{exit, event(OutputDrained), event(PeerClosed)}, "reply(true) return(signal TERM)"},
		{"drain, exit, close", []Event{event(OutputDrained), exit, event(PeerClosed)}, "reply(true) return(signal TERM)"},
		{"exit, close, drain", []Event{exit, event(PeerClosed), event(OutputDrained)}, "reply(true) return(signal TERM)"},
		{"second exit refused", []Event{exit, exit, event(OutputDrained), event(PeerClosed)}, "reply(true) reply(false) return(signal TERM)"},
		{"close without exit", []Event{event(OutputDrained), event(PeerClosed)}, "return"},
		{"exit after done", []Event{event(OutputDrained), event(PeerClosed), exit}, "return reply(false)"},
		{"cancelled while waiting", []Event{event(OutputDrained), event(Cancelled), event(PeerClosed)}, "close return"},
		{"cancelled after the exit", []Event{exit, event(Cancelled)}, "reply(true) close return(signal TERM)"},
		{"server events ignored", []Event{event(ProcessExited), event(HangupTimeout), event(OutputDrained), event(PeerClosed)}, "return"},
	} {
		var c Client
		var out []string
		for _, e := range tc.evs {
			var effs []Effect
			c, effs = c.Step(e)
			for _, f := range effs {
				out = append(out, f.String())
			}
		}
		if got := strings.Join(out, " "); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
