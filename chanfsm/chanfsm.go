package chanfsm

import (
	"fmt"
	"maps"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// Phase is where a channel is in its life.
type Phase uint8

// Phases. The zero State is Idle.
const (
	// Idle: nothing sent or received yet.
	Idle Phase = iota
	// Opening: we sent open and wait for open_ok or open_err.
	Opening
	// Offered: the peer sent open and waits for our accept or reject.
	Offered
	// Open: both sides agreed; data may flow subject to half-close.
	Open
	// Closing: we sent close and wait for the peer's.
	Closing
	// Done: both closes are through, or the open failed, or the mux
	// closed. Nothing more happens on the channel.
	Done
)

var phaseNames = [...]string{"idle", "opening", "offered", "open", "closing", "done"}

// String implements fmt.Stringer.
func (p Phase) String() string {
	if int(p) < len(phaseNames) {
		return phaseNames[p]
	}
	return fmt.Sprintf("phase(%d)", uint8(p))
}

// EventKind names a normalized event.
type EventKind uint8

// Local events come from the application through the mux API; peer events
// come from the transport.
const (
	// LocalOpen: the application opens a channel (Idle only).
	LocalOpen EventKind = iota + 1
	// LocalAccept and LocalReject decide on the peer's open.
	LocalAccept
	LocalReject
	// LocalCancelOpen: the opener gave up (its context ended) before or
	// as the answer arrived.
	LocalCancelOpen
	// LocalData: the application writes; Event.Frame is KindData or
	// KindStderr.
	LocalData
	// LocalEOF is CloseWrite; LocalEOR is CloseRead; LocalClose is Close.
	LocalEOF
	LocalEOR
	LocalClose
	// LocalRequest sends a request; the effect carries the new id.
	LocalRequest
	// LocalCancelRequest: the requester stopped waiting for Event.ReqID.
	LocalCancelRequest
	// LocalReply answers the peer's request Event.ReqID.
	LocalReply

	// OpenReceived: the peer's open (Idle only).
	OpenReceived
	// OpenOKReceived and OpenErrReceived answer our open. For
	// OpenErrReceived, Event.Err is the error to report to the opener.
	OpenOKReceived
	OpenErrReceived
	// DataReceived: Event.Frame is KindData or KindStderr.
	DataReceived
	EOFReceived
	EORReceived
	CloseReceived
	// CreditReceived: a window grant (inbandmux).
	CreditReceived
	// RequestReceived and ReplyReceived carry Event.ReqID.
	RequestReceived
	ReplyReceived
	// StreamClosed: the transport stream ended (FIN or reset) without
	// the peer's close frame before it (nativemux).
	StreamClosed
	// MuxClosed: the whole connection ended.
	MuxClosed

	numEventKinds = int(MuxClosed)
)

var eventNames = [...]string{"", "LocalOpen", "LocalAccept", "LocalReject", "LocalCancelOpen", "LocalData", "LocalEOF", "LocalEOR", "LocalClose", "LocalRequest", "LocalCancelRequest", "LocalReply",
	"OpenReceived", "OpenOKReceived", "OpenErrReceived", "DataReceived", "EOFReceived", "EORReceived", "CloseReceived", "CreditReceived", "RequestReceived", "ReplyReceived", "StreamClosed", "MuxClosed"}

// String implements fmt.Stringer.
func (k EventKind) String() string {
	if int(k) < len(eventNames) && k > 0 {
		return eventNames[k]
	}
	return fmt.Sprintf("event(%d)", uint8(k))
}

// Local reports whether the event comes from the application.
func (k EventKind) Local() bool { return k >= LocalOpen && k <= LocalReply }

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
	Kind EventKind
	// Frame is KindData or KindStderr for LocalData and DataReceived.
	Frame frame.Kind
	// ReqID names the request for LocalCancelRequest, LocalReply,
	// RequestReceived and ReplyReceived.
	ReqID uint32
	// Err is what OpenErrReceived reports to the opener.
	Err error
}

// EffectKind names an output the adapter must carry out.
type EffectKind uint8

// Effects. The adapter executes them in order.
const (
	// SendFrame: send a frame of kind Effect.Frame (with Effect.ReqID for
	// request and reply) on the channel.
	SendFrame EffectKind = iota + 1
	// CloseWrite: half-close the transport stream (FIN) after the frames
	// before it. Without native streams there is nothing to do.
	CloseWrite
	// Release: forget the channel: drop it from the mux's table and free
	// its stream and cipher states. Emitted exactly once, last.
	Release
	// OpenDone: report the outcome of Open, Effect.Err (nil is success).
	// Emitted at most once per opened channel.
	OpenDone
	// Deliver: hand a received frame (Effect.Frame: data, stderr,
	// request, reply, credit; Effect.ReqID) to the application.
	Deliver
	// Discard: drop received data the application will not read; the
	// window is still credited.
	Discard
	// Wake: a half-close changed; wake blocked readers and writers.
	Wake
	// FailWaiters: the local side is finished; every blocked call and
	// request waiter wakes with an error and the request queue closes.
	// Emitted at most once.
	FailWaiters
	// Reject: the local event is not allowed now; the API call returns
	// Effect.Err.
	Reject
	// Violation: the peer broke the protocol; the mux fails the
	// connection with Effect.Err (wrapping mux.ErrProtocol).
	Violation
)

var effectNames = [...]string{"", "send", "closewrite", "release", "opendone", "deliver", "discard", "wake", "fail", "reject", "violation"}

// Effect is one output.
type Effect struct {
	Kind  EffectKind
	Frame frame.Kind
	ReqID uint32
	Err   error
}

// String renders an effect compactly, e.g. send(request#2).
func (e Effect) String() string {
	n := effectNames[e.Kind]
	switch e.Kind {
	case SendFrame, Deliver, Discard:
		s := frameName(e.Frame)
		if e.Frame == frame.KindRequest || e.Frame == frame.KindReply {
			s = fmt.Sprintf("%s#%d", s, e.ReqID)
		}
		return n + "(" + s + ")"
	case OpenDone, Reject:
		if e.Err == nil {
			return n + "(ok)"
		}
		return n + "(" + e.Err.Error() + ")"
	}
	return n
}

var frameNames = map[frame.Kind]string{
	frame.KindOpen: "open", frame.KindOpenOK: "open_ok", frame.KindOpenErr: "open_err",
	frame.KindData: "data", frame.KindStderr: "stderr", frame.KindCredit: "credit",
	frame.KindEOF: "eof", frame.KindEOR: "eor", frame.KindClose: "close",
	frame.KindRequest: "request", frame.KindReply: "reply",
}

func frameName(k frame.Kind) string {
	if n, ok := frameNames[k]; ok {
		return n
	}
	return fmt.Sprintf("kind%d", k)
}

// State is one channel's lifecycle. The zero value is Idle. A State is a
// value: Step never modifies the receiver.
type State struct {
	Phase Phase
	// Abandoned: the opener gave up before the answer; an open_ok is met
	// with close.
	Abandoned bool
	// Half-close flags, each direction and each side.
	LocalEOF, PeerEOF, LocalEOR, PeerEOR bool
	// LocalClosed: we sent close. PeerClosed: the peer did (or its stream
	// ended).
	LocalClosed, PeerClosed bool
	// Failed: FailWaiters was emitted.
	Failed bool

	nextReq uint32
	// pending holds our requests awaiting a reply; true once the
	// requester stopped waiting, so the late reply is dropped rather than
	// taken for an unknown one. Copied on write.
	pending map[uint32]bool
}

// Outstanding is the number of our requests still awaiting a reply.
func (s State) Outstanding() int { return len(s.pending) }

// String renders the state for test failures.
func (s State) String() string {
	out := s.Phase.String()
	flag := func(b bool, n string) {
		if b {
			out += " " + n
		}
	}
	flag(s.Abandoned, "abandoned")
	flag(s.LocalEOF, "localEOF")
	flag(s.PeerEOF, "peerEOF")
	flag(s.LocalEOR, "localEOR")
	flag(s.PeerEOR, "peerEOR")
	flag(s.LocalClosed, "localClosed")
	flag(s.PeerClosed, "peerClosed")
	flag(s.Failed, "failed")
	if len(s.pending) > 0 {
		out += fmt.Sprintf(" pending=%v", s.pending)
	}
	return out
}

// Writable reports why the application may not send data now, or nil.
func (s State) Writable() error {
	switch {
	case s.Phase != Open || s.Failed || s.LocalEOF || s.LocalClosed:
		return mux.ErrClosed
	case s.PeerEOR:
		return mux.ErrPeerStoppedReading
	}
	return nil
}

// Readable reports whether more data may still arrive for the
// application: false once the peer sent eof or close, or we sent eor or
// close.
func (s State) Readable() bool {
	return (s.Phase == Open || s.Phase == Opening || s.Phase == Offered) &&
		!s.PeerEOF && !s.PeerClosed && !s.LocalEOR && !s.LocalClosed && !s.Failed
}

func violation(e Event, s State) []Effect {
	return []Effect{{Kind: Violation, Err: fmt.Errorf("%w: %v in state %v", mux.ErrProtocol, e.Kind, s.Phase)}}
}

func reject(err error) []Effect { return []Effect{{Kind: Reject, Err: err}} }

func send(k frame.Kind) Effect { return Effect{Kind: SendFrame, Frame: k} }

// Step applies one event and returns the next state and the effects, in
// the order the adapter must execute them.
func (s State) Step(e Event) (State, []Effect) {
	if e.Kind.Local() {
		return s.local(e)
	}
	return s.peer(e)
}

// closeLocal sends our close and half-closes the stream, once.
func (s *State) closeLocal(effs []Effect) []Effect {
	if s.LocalClosed {
		return effs
	}
	s.LocalClosed = true
	return append(effs, send(frame.KindClose), Effect{Kind: CloseWrite})
}

// fail wakes every waiter, once; our outstanding requests are given up.
func (s *State) fail(effs []Effect) []Effect {
	if s.Failed {
		return effs
	}
	s.Failed = true
	if len(s.pending) > 0 {
		p := make(map[uint32]bool, len(s.pending))
		for id := range s.pending {
			p[id] = true
		}
		s.pending = p
	}
	return append(effs, Effect{Kind: FailWaiters})
}

// finish ends the channel: waiters fail, then it is released.
func (s *State) finish(effs []Effect) []Effect {
	effs = s.fail(effs)
	s.Phase = Done
	return append(effs, Effect{Kind: Release})
}

func (s State) local(e Event) (State, []Effect) {
	var effs []Effect
	switch s.Phase {
	case Idle:
		if e.Kind == LocalOpen {
			s.Phase = Opening
			return s, []Effect{send(frame.KindOpen)}
		}
		return s, reject(mux.ErrClosed)
	case Opening:
		if e.Kind == LocalCancelOpen {
			if s.Abandoned {
				return s, nil
			}
			s.Abandoned = true
			return s, s.fail(nil)
		}
		return s, reject(mux.ErrClosed)
	case Offered:
		switch e.Kind {
		case LocalAccept:
			s.Phase = Open
			return s, []Effect{send(frame.KindOpenOK)}
		case LocalReject:
			s.LocalClosed = true
			return s, s.finish([]Effect{send(frame.KindOpenErr), {Kind: CloseWrite}})
		}
		return s, reject(mux.ErrClosed)
	case Done:
		switch e.Kind {
		case LocalClose, LocalEOF, LocalEOR, LocalCancelOpen, LocalCancelRequest:
			return s, nil
		}
		return s, reject(mux.ErrClosed)
	}
	// Open or Closing.
	switch e.Kind {
	case LocalData:
		if err := s.Writable(); err != nil {
			return s, reject(err)
		}
		return s, []Effect{send(e.Frame)}
	case LocalEOF:
		if s.LocalEOF || s.LocalClosed {
			return s, nil
		}
		s.LocalEOF = true
		return s, []Effect{send(frame.KindEOF), {Kind: Wake}}
	case LocalEOR:
		if s.LocalEOR || s.LocalClosed {
			return s, nil
		}
		s.LocalEOR = true
		return s, []Effect{send(frame.KindEOR), {Kind: Wake}}
	case LocalClose, LocalCancelOpen:
		if s.LocalClosed {
			return s, nil
		}
		effs = s.closeLocal(effs)
		effs = s.fail(effs)
		s.Phase = Closing
		return s, effs
	case LocalRequest:
		if s.LocalClosed || s.Failed {
			return s, reject(mux.ErrClosed)
		}
		s.nextReq++
		s.pending = maps.Clone(s.pending)
		if s.pending == nil {
			s.pending = map[uint32]bool{}
		}
		s.pending[s.nextReq] = false
		return s, []Effect{{Kind: SendFrame, Frame: frame.KindRequest, ReqID: s.nextReq}}
	case LocalCancelRequest:
		if cancelled, ok := s.pending[e.ReqID]; ok && !cancelled {
			s.pending = maps.Clone(s.pending)
			s.pending[e.ReqID] = true
		}
		return s, nil
	case LocalReply:
		if s.LocalClosed {
			// Our close went first; the peer drops the channel on it and
			// would take a reply as a protocol violation.
			return s, reject(mux.ErrClosed)
		}
		return s, []Effect{{Kind: SendFrame, Frame: frame.KindReply, ReqID: e.ReqID}}
	}
	return s, reject(mux.ErrClosed)
}

func (s State) peer(e Event) (State, []Effect) {
	if e.Kind == MuxClosed {
		if s.Phase == Done {
			return s, nil
		}
		var effs []Effect
		if s.Phase == Opening && !s.Abandoned {
			effs = append(effs, Effect{Kind: OpenDone, Err: mux.ErrClosed})
		}
		s.PeerClosed = true
		return s, s.finish(effs)
	}
	switch s.Phase {
	case Idle:
		if e.Kind == OpenReceived {
			s.Phase = Offered
			return s, nil
		}
		return s, violation(e, s)
	case Opening:
		switch e.Kind {
		case OpenOKReceived:
			s.Phase = Open
			if s.Abandoned {
				// Tell the peer and wait for its close.
				effs := s.closeLocal(nil)
				s.Phase = Closing
				return s, effs
			}
			return s, []Effect{{Kind: OpenDone}}
		case OpenErrReceived:
			var effs []Effect
			if !s.Abandoned {
				effs = append(effs, Effect{Kind: OpenDone, Err: e.Err})
			}
			s.LocalClosed, s.PeerClosed = true, true
			return s, s.finish(effs)
		case StreamClosed:
			// The peer hung up without answering.
			var effs []Effect
			if !s.Abandoned {
				effs = append(effs, Effect{Kind: OpenDone, Err: mux.ErrClosed})
			}
			s.PeerClosed = true
			return s, s.finish(effs)
		}
		return s, violation(e, s)
	case Offered:
		if e.Kind == StreamClosed {
			s.PeerClosed = true
			return s, s.finish(nil)
		}
		return s, violation(e, s)
	case Done:
		return s, violation(e, s)
	}
	// Open or Closing.
	switch e.Kind {
	case DataReceived:
		if s.PeerEOF {
			return s, violation(e, s)
		}
		if s.LocalEOR || s.LocalClosed || s.Failed {
			return s, []Effect{{Kind: Discard, Frame: e.Frame}}
		}
		return s, []Effect{{Kind: Deliver, Frame: e.Frame}}
	case EOFReceived:
		if s.PeerEOF {
			return s, violation(e, s)
		}
		s.PeerEOF = true
		return s, []Effect{{Kind: Wake}}
	case EORReceived:
		if s.PeerEOR {
			return s, violation(e, s)
		}
		s.PeerEOR = true
		return s, []Effect{{Kind: Wake}}
	case CreditReceived:
		if s.LocalClosed {
			return s, nil
		}
		return s, []Effect{{Kind: Deliver, Frame: frame.KindCredit}}
	case CloseReceived, StreamClosed:
		s.PeerClosed = true
		effs := s.closeLocal(nil)
		return s, s.finish(effs)
	case RequestReceived:
		if s.LocalClosed {
			// Nothing follows our close; the request dies with it.
			return s, nil
		}
		return s, []Effect{{Kind: Deliver, Frame: frame.KindRequest, ReqID: e.ReqID}}
	case ReplyReceived:
		cancelled, ok := s.pending[e.ReqID]
		if !ok {
			return s, violation(e, s)
		}
		s.pending = maps.Clone(s.pending)
		delete(s.pending, e.ReqID)
		if cancelled {
			return s, nil // a late reply to a request we gave up on
		}
		return s, []Effect{{Kind: Deliver, Frame: frame.KindReply, ReqID: e.ReqID}}
	}
	return s, violation(e, s)
}
