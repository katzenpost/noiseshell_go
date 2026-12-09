package noise

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Hello is the initiator's first encrypted handshake payload (message 3 of
// XX and pqXX; PLAN section 4 step 1): the account the client asks to log
// in as. It is encrypted to the responder's ephemeral and static keys and
// authenticated by the initiator's static key, so the server learns the
// requested user and the client identity together.
type Hello struct {
	User string `cbor:"0,keyasint"`
}

// HelloMessageIndex is the index, among the initiator's own messages, of
// the one that carries the Hello (0-based): the second message the
// initiator sends, which is the first encrypted one in XX and pqXX.
const HelloMessageIndex = 1

// MaxUserLen bounds the user field.
const MaxUserLen = 256

// ErrHello is a malformed Hello payload.
var ErrHello = errors.New("noise: malformed hello payload")

var (
	helloEnc = mustHelloEnc()
	helloDec = mustHelloDec()
)

func mustHelloEnc() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

func mustHelloDec() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   4,
		MaxMapPairs:       16,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// Marshal encodes the hello deterministically.
func (h *Hello) Marshal() ([]byte, error) {
	if len(h.User) == 0 || len(h.User) > MaxUserLen {
		return nil, fmt.Errorf("%w: user must be 1 to %d bytes", ErrHello, MaxUserLen)
	}
	return helloEnc.Marshal(h)
}

// UnmarshalHello decodes a hello strictly.
func UnmarshalHello(b []byte) (*Hello, error) {
	var h Hello
	if err := helloDec.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHello, err)
	}
	if len(h.User) == 0 || len(h.User) > MaxUserLen {
		return nil, fmt.Errorf("%w: user must be 1 to %d bytes", ErrHello, MaxUserLen)
	}
	return &h, nil
}

// HelloPayloads returns the payloads slice for Run with the hello in place.
func HelloPayloads(h *Hello) ([][]byte, error) {
	b, err := h.Marshal()
	if err != nil {
		return nil, err
	}
	p := make([][]byte, HelloMessageIndex+1)
	p[HelloMessageIndex] = b
	return p, nil
}
