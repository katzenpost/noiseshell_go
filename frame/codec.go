package frame

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Errors returned by Unmarshal.
var (
	ErrTooLarge    = errors.New("frame: encoded frame exceeds MaxFrameSize")
	ErrUnknownKind = errors.New("frame: unknown frame kind")
	ErrPayload     = errors.New("frame: payload exceeds MaxPayload")
)

// envelope is the outer map on the wire.
type envelope struct {
	Kind Kind            `cbor:"0,keyasint"`
	Body cbor.RawMessage `cbor:"1,keyasint"`
}

// EncMode is the single deterministic encoder.
var EncMode = mustEncMode()

// DecMode is the single strict decoder.
var DecMode = mustDecMode()

func mustEncMode() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

func mustDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   maxNestedLevels,
		MaxMapPairs:       maxMapPairs,
		MaxArrayElements:  maxArrayElements,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// Marshal encodes a frame as an envelope.
func Marshal(f Frame) ([]byte, error) {
	if err := checkPayload(f); err != nil {
		return nil, err
	}
	body, err := EncMode.Marshal(f)
	if err != nil {
		return nil, err
	}
	return EncMode.Marshal(envelope{Kind: f.Kind(), Body: body})
}

// Unmarshal decodes one envelope into the frame struct of its kind.
func Unmarshal(b []byte) (Frame, error) {
	if len(b) > MaxFrameSize {
		return nil, ErrTooLarge
	}
	var env envelope
	if err := DecMode.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("frame: envelope: %w", err)
	}
	f := newFrame(env.Kind)
	if f == nil {
		return nil, fmt.Errorf("%w %d", ErrUnknownKind, env.Kind)
	}
	if err := DecMode.Unmarshal(env.Body, f); err != nil {
		return nil, fmt.Errorf("frame: body of kind %d: %w", env.Kind, err)
	}
	if err := checkPayload(f); err != nil {
		return nil, err
	}
	return f, nil
}

func checkPayload(f Frame) error {
	var n int
	switch v := f.(type) {
	case *Data:
		n = len(v.Bytes)
	case Data:
		n = len(v.Bytes)
	case *Stderr:
		n = len(v.Bytes)
	case Stderr:
		n = len(v.Bytes)
	}
	if n > MaxPayload {
		return ErrPayload
	}
	return nil
}
