package channel

import (
	"errors"
	"fmt"

	"github.com/katzenpost/noiseshell_go/frame"
)

// ErrUnknownRequest is a request kind this package does not define.
var ErrUnknownRequest = errors.New("channel: unknown request kind")

// Body is the typed params of one request kind. Bodies encode as CBOR maps
// with integer keys through frame's deterministic encoder and strict
// decoder.
type Body interface {
	RequestKind() string
}

// PTY asks for a pseudo-terminal. Modes are RFC 4254 section 8 terminal
// modes, opcode to value (term.Modes); absent means the server's defaults.
type PTY struct {
	Term    string           `cbor:"0,keyasint"`
	Cols    uint32           `cbor:"1,keyasint"`
	Rows    uint32           `cbor:"2,keyasint"`
	XPixels uint32           `cbor:"3,keyasint,omitempty"`
	YPixels uint32           `cbor:"4,keyasint,omitempty"`
	Modes   map[uint8]uint32 `cbor:"5,keyasint,omitempty"`
	// EchoAck asks for echo_ack markers in the output (phase 5b, for
	// predictive local echo); the server sends none otherwise.
	EchoAck bool `cbor:"6,keyasint,omitempty"`
}

// Env sets one environment variable for the session.
type Env struct {
	Name  string `cbor:"0,keyasint"`
	Value string `cbor:"1,keyasint"`
}

// Shell starts the user's login shell.
type Shell struct{}

// Exec runs one command string (argv joined by single spaces, as ssh).
type Exec struct {
	Command string `cbor:"0,keyasint"`
}

// Subsystem starts a named subsystem.
type Subsystem struct {
	Name string `cbor:"0,keyasint"`
}

// Winch reports a terminal size change.
type Winch struct {
	Cols    uint32 `cbor:"0,keyasint"`
	Rows    uint32 `cbor:"1,keyasint"`
	XPixels uint32 `cbor:"2,keyasint,omitempty"`
	YPixels uint32 `cbor:"3,keyasint,omitempty"`
}

// Signal delivers a signal by name without the SIG prefix (RFC 4254 6.9).
type Signal struct {
	Name string `cbor:"0,keyasint"`
}

// ExitStatus reports the command's exit status (server to client).
type ExitStatus struct {
	Status uint32 `cbor:"0,keyasint"`
}

// ExitSignal reports that the command died from a signal.
type ExitSignal struct {
	Signal     string `cbor:"0,keyasint"`
	CoreDumped bool   `cbor:"1,keyasint,omitempty"`
	Message    string `cbor:"2,keyasint,omitempty"`
}

// RequestKind implements Body.
func (*PTY) RequestKind() string { return RequestPTY }

// RequestKind implements Body.
func (*Env) RequestKind() string { return RequestEnv }

// RequestKind implements Body.
func (*Shell) RequestKind() string { return RequestShell }

// RequestKind implements Body.
func (*Exec) RequestKind() string { return RequestExec }

// RequestKind implements Body.
func (*Subsystem) RequestKind() string { return RequestSubsystem }

// RequestKind implements Body.
func (*Winch) RequestKind() string { return RequestWinch }

// RequestKind implements Body.
func (*Signal) RequestKind() string { return RequestSignal }

// RequestKind implements Body.
func (*ExitStatus) RequestKind() string { return RequestExitStatus }

// RequestKind implements Body.
func (*ExitSignal) RequestKind() string { return RequestExitSignal }

// newBody returns the empty body for a kind, or nil.
func newBody(kind string) Body {
	switch kind {
	case RequestPTY:
		return &PTY{}
	case RequestEnv:
		return &Env{}
	case RequestShell:
		return &Shell{}
	case RequestExec:
		return &Exec{}
	case RequestSubsystem:
		return &Subsystem{}
	case RequestWinch:
		return &Winch{}
	case RequestSignal:
		return &Signal{}
	case RequestExitStatus:
		return &ExitStatus{}
	case RequestExitSignal:
		return &ExitSignal{}
	}
	return nil
}

// EncodeRequest encodes a body as the Request frame's Params.
func EncodeRequest(b Body) (frame.Params, error) {
	p, err := frame.EncMode.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("channel: encode %s: %w", b.RequestKind(), err)
	}
	return p, nil
}

// DecodeRequest decodes a Request frame's Params for its kind. Empty
// params decode as the zero body.
func DecodeRequest(kind string, p frame.Params) (Body, error) {
	b := newBody(kind)
	if b == nil {
		return nil, fmt.Errorf("%w %q", ErrUnknownRequest, kind)
	}
	if len(p) == 0 {
		return b, nil
	}
	if err := frame.DecMode.Unmarshal(p, b); err != nil {
		return nil, fmt.Errorf("channel: decode %s: %w", kind, err)
	}
	return b, nil
}
