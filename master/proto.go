package master

import (
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/frame"
)

// Request is a thin client's session request; the descriptors travel as
// ancillary data on the same message.
type Request struct {
	Command string        `cbor:"0,keyasint"`
	Env     []channel.Env `cbor:"1,keyasint,omitempty"`
	PTY     *channel.PTY  `cbor:"2,keyasint,omitempty"`
	// Predict is the thin client's --predict mode for the session the
	// master runs for it; empty predicts nothing.
	Predict string `cbor:"3,keyasint,omitempty"`
}

// Exit ends the exchange: the remote exit code, or an error message with
// code session.ExitNoStatus.
type Exit struct {
	Code  int    `cbor:"0,keyasint"`
	Error string `cbor:"1,keyasint,omitempty"`
}

// envelope is the outer record map.
type envelope struct {
	Kind uint8           `cbor:"0,keyasint"`
	Body cbor.RawMessage `cbor:"1,keyasint"`
}

// ErrProtocol is a malformed or out-of-order message on the socket.
var ErrProtocol = errors.New("master: protocol violation")

var encMode = frame.EncMode

// decMode allows a pty modes map inside the request.
var decMode = mustDecMode()

func mustDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxMapPairs:       128,
		MaxArrayElements:  256,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// encode builds one record.
func encode(kind uint8, body any) ([]byte, error) {
	b, err := encMode.Marshal(body)
	if err != nil {
		return nil, err
	}
	env, err := encMode.Marshal(envelope{Kind: kind, Body: b})
	if err != nil {
		return nil, err
	}
	if len(env) > MaxMessage {
		return nil, fmt.Errorf("%w: message of %d bytes", ErrProtocol, len(env))
	}
	out := make([]byte, 2+len(env))
	out[0], out[1] = byte(len(env)>>8), byte(len(env))
	copy(out[2:], env)
	return out, nil
}

// decode parses one record body.
func decode(rec []byte) (uint8, cbor.RawMessage, error) {
	var env envelope
	if err := decMode.Unmarshal(rec, &env); err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	return env.Kind, env.Body, nil
}

// readRecord reads one length-prefixed record from r.
func readRecord(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n > MaxMessage {
		return nil, fmt.Errorf("%w: record of %d bytes", ErrProtocol, n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}
