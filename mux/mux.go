package mux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors shared by both implementations.
var (
	// ErrClosed is returned by operations on a closed channel or mux.
	ErrClosed = errors.New("mux: closed")
	// ErrPeerStoppedReading is returned by Write after the peer sent eor.
	ErrPeerStoppedReading = errors.New("mux: peer will read no more (eor)")
	// ErrProtocol is a peer violation: unknown channel, window overrun,
	// malformed record. The connection is closed.
	ErrProtocol = errors.New("mux: protocol violation")
	// ErrRefused: the peer sent refused (the server did not authorize the
	// client for the requested account) and the connection is closed. The
	// server gives no reason, by design.
	ErrRefused = errors.New("mux: authentication refused by the server")
)

// OpenError is the peer's open_err.
type OpenError struct {
	Code uint32
	Msg  string
}

// Error implements error.
func (e *OpenError) Error() string {
	return fmt.Sprintf("mux: channel open refused (code %d): %s", e.Code, e.Msg)
}

// Mux presents one authenticated connection as independent channels. The
// channel layer does not know which implementation it is on. Phase 1
// refinement of the plan's sketch: the interface deals in Channels rather
// than raw transport streams, because on inbandmux open, credit, eof and
// eor are frames the mux itself must produce and consume; nativemux maps
// the same calls onto a transport stream per channel plus control frames
// on stream ControlStreamID.
type Mux interface {
	// Open asks the peer for a channel of the given type and waits for
	// open_ok or open_err (*OpenError).
	Open(ctx context.Context, typ string, params frame.Params) (Channel, error)
	// Accept returns the peer's next open, which the caller accepts or
	// rejects.
	Accept(ctx context.Context) (Incoming, error)
	// Global sends a connection-wide request (RFC 4254 global request) and
	// waits for the reply.
	Global(ctx context.Context, kind string, params frame.Params) (ok bool, reply frame.Params, err error)
	// Globals delivers the peer's global requests; each must be answered
	// with Reply. It is closed when the mux closes.
	Globals() <-chan *Request
	// Ping sends a ping and waits for the pong: a round trip that skips
	// the send clock (phase 5: the round-trip estimate behind predictive
	// echo, and the heartbeat).
	Ping(ctx context.Context) error
	// Flush sends what the coalescer holds. Only protocol boundaries call
	// it (end of handshake payload, exit status); applications never do.
	Flush() error
	// Close ends the connection; every channel fails with ErrClosed.
	Close() error
}

// Incoming is a peer's open awaiting a decision.
type Incoming interface {
	Type() string
	Params() frame.Params
	Accept() (Channel, error)
	Reject(code uint32, msg string) error
}

// Channel is one bidirectional byte stream with half-close in each
// direction, extended (stderr) data and request/reply.
type Channel interface {
	io.ReadWriteCloser
	// CloseWrite sends eof: this side writes no more. Read still works.
	CloseWrite() error
	// CloseRead sends eor: this side reads no more; the peer's writes fail
	// with ErrPeerStoppedReading. Write still works.
	CloseRead() error
	// Stderr carries extended data: Write sends it, Read receives it.
	Stderr() io.ReadWriter
	// Request sends a channel request and waits for the reply.
	Request(ctx context.Context, kind string, params frame.Params) (ok bool, reply frame.Params, err error)
	// EchoAck sends an echo_ack marker after the data written so far
	// (phase 5b, spec 5.1): the output before it shows the effect of the
	// peer's input up to byte seq. It waits for the send clock like data.
	EchoAck(seq uint64) error
	// ReadEchoAck is Read that also reports the peer's echo_ack markers
	// at their place in the stream: it returns no data past a marker not
	// yet reported, and ack is the newest marker passed by this call (0
	// for none). It may return n == 0 with ack > 0.
	ReadEchoAck(p []byte) (n int, ack uint64, err error)
	// Requests delivers the peer's requests; each must be answered with
	// Reply. The channel is closed when the Channel closes.
	Requests() <-chan *Request
	ID() uint32
	Type() string
}

// Request is a peer's channel request.
type Request struct {
	Kind   string
	Params frame.Params
	reply  func(ok bool, params frame.Params) error
}

// NewRequest is used by implementations to build a Request.
func NewRequest(kind string, params frame.Params, reply func(ok bool, params frame.Params) error) *Request {
	return &Request{Kind: kind, Params: params, reply: reply}
}

// Reply answers the request.
func (r *Request) Reply(ok bool, params frame.Params) error {
	return r.reply(ok, params)
}

// FlushesNow reports whether a frame of kind k makes a coalescer send what
// it holds at once instead of on the send clock (phase 5a). The control
// frames do: each is a round trip some caller is waiting on, and on a
// high-latency transport whose clock is seconds, waiting for it would turn
// a small exec into many clock ticks. data, stderr and credit wait for the
// clock, which is what batches keystrokes and bulk bytes into records.
// The data queued before a control frame leaves with it.
func FlushesNow(k frame.Kind) bool {
	switch k {
	case frame.KindOpen, frame.KindOpenOK, frame.KindOpenErr,
		frame.KindRequest, frame.KindReply, frame.KindGlobal, frame.KindGlobalReply,
		frame.KindEOF, frame.KindEOR, frame.KindClose, frame.KindRefused,
		frame.KindPing, frame.KindPong:
		return true
	}
	return false
}

// SendInterval is the coalescer's send clock for a transport (PLAN 3.3a):
// mosh's RTT/2 clamped to [FlushFloor, FlushCeilingBase], except that the
// ceiling rises with the RTT on slow transports, so for RTTHint above
// 2*FlushCeilingBase the interval is simply RTTHint/2.
func SendInterval(caps transport.Caps) time.Duration {
	d := caps.RTTHint * FlushRTTNumerator / FlushRTTDenominator
	ceiling := FlushCeilingBase
	if d > ceiling {
		ceiling = d
	}
	if d < FlushFloor {
		return FlushFloor
	}
	if d > ceiling {
		return ceiling
	}
	return d
}
