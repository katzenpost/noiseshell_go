package chanfsm

import (
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

var errRefused = errors.New("refused")

// event is the canonical event of each kind used by the matrix.
func event(k EventKind) Event {
	e := Event{Kind: k, ReqID: 1}
	switch k {
	case LocalData, DataReceived:
		e.Frame = frame.KindData
	case OpenErrReceived:
		e.Err = errRefused
	}
	return e
}

func run(t *testing.T, evs ...Event) State {
	t.Helper()
	var s State
	for _, e := range evs {
		var effs []Effect
		s, effs = s.Step(e)
		for _, f := range effs {
			if f.Kind == Violation || f.Kind == Reject {
				t.Fatalf("building state: %v gave %v", e.Kind, f)
			}
		}
	}
	return s
}

func ev(k EventKind) Event { return event(k) }

func render(s State, effs []Effect) string {
	parts := make([]string, 0, len(effs))
	for _, e := range effs {
		parts = append(parts, e.String())
	}
	return s.Phase.String() + "|" + strings.Join(parts, " ")
}

// matrix lists, for each representative state, the outcome of every event
// that is legal there. Every other peer event must be a protocol
// violation and every other local event must be refused with
// mux.ErrClosed, both leaving the state unchanged.
var matrix = []struct {
	name  string
	build []Event
	want  map[EventKind]string
}{
	{"idle", nil, map[EventKind]string{
		LocalOpen:    "opening|send(open)",
		OpenReceived: "offered|",
		MuxClosed:    "done|fail release",
	}},
	{"opening", []Event{ev(LocalOpen)}, map[EventKind]string{
		LocalCancelOpen: "opening|fail",
		OpenOKReceived:  "open|opendone(ok)",
		OpenErrReceived: "done|opendone(refused) fail release",
		StreamClosed:    "done|opendone(mux: closed) fail release",
		MuxClosed:       "done|opendone(mux: closed) fail release",
	}},
	{"opening abandoned", []Event{ev(LocalOpen), ev(LocalCancelOpen)}, map[EventKind]string{
		LocalCancelOpen: "opening|",
		OpenOKReceived:  "closing|send(close) closewrite",
		OpenErrReceived: "done|release",
		StreamClosed:    "done|release",
		MuxClosed:       "done|release",
	}},
	{"offered", []Event{ev(OpenReceived)}, map[EventKind]string{
		LocalAccept:  "open|send(open_ok)",
		LocalReject:  "done|send(open_err) closewrite fail release",
		StreamClosed: "done|fail release",
		MuxClosed:    "done|fail release",
	}},
	{"open", []Event{ev(LocalOpen), ev(OpenOKReceived)}, openRow(nil)},
	{"open (accepted)", []Event{ev(OpenReceived), ev(LocalAccept)}, openRow(nil)},
	{"open peerEOF", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(EOFReceived)}, openRow(map[EventKind]string{
		DataReceived: "", EOFReceived: "",
	})},
	{"open localEOF", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalEOF)}, openRow(map[EventKind]string{
		LocalData: "", LocalEOF: "open|",
	})},
	{"open localEOR", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalEOR)}, openRow(map[EventKind]string{
		LocalEOR: "open|", DataReceived: "open|discard(data)",
	})},
	{"open peerEOR", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(EORReceived)}, openRow(map[EventKind]string{
		LocalData: "open|reject(mux: peer will read no more (eor))", EORReceived: "",
	})},
	{"open request pending", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalRequest)}, openRow(map[EventKind]string{
		LocalRequest:  "open|send(request#2)",
		ReplyReceived: "open|deliver(reply#1)",
	})},
	{"open request cancelled", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalRequest), ev(LocalCancelRequest)}, openRow(map[EventKind]string{
		LocalRequest:  "open|send(request#2)",
		ReplyReceived: "open|",
	})},
	{"closing", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalClose)}, closingRow(nil)},
	{"closing request pending", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalRequest), ev(LocalClose)}, closingRow(map[EventKind]string{
		ReplyReceived: "closing|",
	})},
	{"done", []Event{ev(LocalOpen), ev(OpenOKReceived), ev(LocalClose), ev(CloseReceived)}, map[EventKind]string{
		LocalClose: "done|", LocalEOF: "done|", LocalEOR: "done|", LocalCancelOpen: "done|", LocalCancelRequest: "done|",
		MuxClosed: "done|",
	}},
}

// openRow is the Open state's row with overrides; "" deletes an entry
// (making the event illegal).
func openRow(over map[EventKind]string) map[EventKind]string {
	m := map[EventKind]string{
		LocalData:          "open|send(data)",
		LocalEOF:           "open|send(eof) wake",
		LocalEOR:           "open|send(eor) wake",
		LocalClose:         "closing|send(close) closewrite fail",
		LocalCancelOpen:    "closing|send(close) closewrite fail",
		LocalRequest:       "open|send(request#1)",
		LocalCancelRequest: "open|",
		LocalReply:         "open|send(reply#1)",
		DataReceived:       "open|deliver(data)",
		EOFReceived:        "open|wake",
		EORReceived:        "open|wake",
		CreditReceived:     "open|deliver(credit)",
		CloseReceived:      "done|send(close) closewrite fail release",
		StreamClosed:       "done|send(close) closewrite fail release",
		RequestReceived:    "open|deliver(request#1)",
		MuxClosed:          "done|fail release",
	}
	return apply(m, over)
}

func closingRow(over map[EventKind]string) map[EventKind]string {
	m := map[EventKind]string{
		LocalEOF:           "closing|",
		LocalEOR:           "closing|",
		LocalClose:         "closing|",
		LocalCancelOpen:    "closing|",
		LocalCancelRequest: "closing|",
		DataReceived:       "closing|discard(data)",
		EOFReceived:        "closing|wake",
		EORReceived:        "closing|wake",
		CreditReceived:     "closing|",
		CloseReceived:      "done|release",
		StreamClosed:       "done|release",
		RequestReceived:    "closing|",
		MuxClosed:          "done|release",
	}
	return apply(m, over)
}

func apply(m, over map[EventKind]string) map[EventKind]string {
	for k, v := range over {
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

// TestMatrix checks every state against every event, legal and illegal.
func TestMatrix(t *testing.T) {
	for _, row := range matrix {
		s0 := run(t, row.build...)
		for _, k := range EventKinds() {
			s1, effs := s0.Step(event(k))
			got := render(s1, effs)
			want, legal := row.want[k]
			if legal {
				if got != want {
					t.Errorf("%s + %v: got %q, want %q", row.name, k, got, want)
				}
				continue
			}
			if len(effs) != 1 || s1.String() != s0.String() {
				t.Errorf("%s + %v: illegal event changed state or gave %q", row.name, k, got)
				continue
			}
			if k.Local() {
				if effs[0].Kind != Reject || !errors.Is(effs[0].Err, mux.ErrClosed) {
					t.Errorf("%s + %v: got %q, want reject(closed)", row.name, k, got)
				}
			} else if effs[0].Kind != Violation || !errors.Is(effs[0].Err, mux.ErrProtocol) {
				t.Errorf("%s + %v: got %q, want violation", row.name, k, got)
			}
		}
	}
}

// TestStepIsPure: stepping a state leaves it (and its request book)
// unchanged.
func TestStepIsPure(t *testing.T) {
	s := run(t, ev(LocalOpen), ev(OpenOKReceived), ev(LocalRequest))
	before := s.String()
	s.Step(Event{Kind: LocalCancelRequest, ReqID: 1})
	s.Step(ev(LocalRequest))
	s.Step(ev(ReplyReceived))
	s.Step(ev(LocalClose))
	if s.String() != before {
		t.Fatalf("Step changed its receiver: %s -> %s", before, s)
	}
}

// TestInvariants walks random event sequences and checks what must hold
// on every path: Release, OpenDone and FailWaiters at most once; nothing
// sent after close or the stream half-close; no data after eof; Done is
// absorbing and released.
func TestInvariants(t *testing.T) {
	kinds := EventKinds()
	for i := range 20000 {
		var s State
		released, opendone, failed, closeSent, eofSent, writeClosed := 0, 0, 0, false, false, false
		for step := range 12 {
			e := event(kinds[rand.IntN(len(kinds))])
			e.ReqID = uint32(rand.IntN(3))
			if e.Kind == LocalData || e.Kind == DataReceived {
				e.Frame = []frame.Kind{frame.KindData, frame.KindStderr}[rand.IntN(2)]
			}
			if i%2 == 0 && step == 0 {
				e = ev(LocalOpen)
			}
			prev := s
			var effs []Effect
			s, effs = s.Step(e)
			for _, f := range effs {
				switch f.Kind {
				case Release:
					released++
				case OpenDone:
					opendone++
				case FailWaiters:
					failed++
				case CloseWrite:
					writeClosed = true
				case SendFrame:
					if writeClosed && f.Frame != frame.KindClose {
						t.Fatalf("%v sent %v after closewrite (from %v)", e.Kind, f, prev)
					}
					if closeSent {
						t.Fatalf("%v sent %v after close (from %v)", e.Kind, f, prev)
					}
					if eofSent && (f.Frame == frame.KindData || f.Frame == frame.KindStderr || f.Frame == frame.KindEOF) {
						t.Fatalf("%v sent %v after eof", e.Kind, f)
					}
					switch f.Frame {
					case frame.KindClose:
						closeSent = true
					case frame.KindEOF:
						eofSent = true
					}
				}
			}
			if released > 1 || opendone > 1 || failed > 1 {
				t.Fatalf("after %v from %v: release %d, opendone %d, fail %d", e.Kind, prev, released, opendone, failed)
			}
			if (s.Phase == Done) != (released == 1) {
				t.Fatalf("after %v from %v: phase %v but released %d", e.Kind, prev, s.Phase, released)
			}
			if s.Phase == Done && !s.Failed {
				t.Fatalf("done without failing waiters: %v", s)
			}
		}
	}
}
