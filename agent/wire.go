package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"github.com/katzenpost/hpqc/util"
)

// Binding is the session binding every DH and Decapsulate request carries
// (PLAN D4): the protocol instance hash (BLAKE2b-256 of the canonical
// protocol string, the Noise prologue's first half), the peer's static
// public key, and the handshake hash so far. The agent logs it and may
// enforce destination constraints from it. nyquist exposes no mid-handshake
// hash accessor, so HandshakeHash is empty in this phase (documented in
// docs/spec/README.md); ProtocolHash and PeerStatic are what the agent
// matches on.
type Binding struct {
	ProtocolHash  []byte `cbor:"0,keyasint,omitempty"`
	PeerStatic    []byte `cbor:"1,keyasint,omitempty"`
	HandshakeHash []byte `cbor:"2,keyasint,omitempty"`
}

// Constraints limit how a stored key may be used, as ssh-add's do.
type Constraints struct {
	// Hosts is the allowed destinations: a dialed host:port, or a
	// canonical protocol string (matched against Binding.ProtocolHash).
	// Empty allows any.
	Hosts []string `cbor:"0,keyasint,omitempty"`
	// Confirm prompts on the agent's controlling terminal before each use;
	// with no terminal the use is refused.
	Confirm bool `cbor:"1,keyasint,omitempty"`
	// LifetimeSeconds removes the key this long after it is added (any
	// uint32 is valid; a value that does not fit is refused when the
	// request is decoded); 0 keeps it until removed.
	LifetimeSeconds uint32 `cbor:"2,keyasint,omitempty"`
}

// IdentityInfo describes one stored key in a list reply (no private half).
type IdentityInfo struct {
	Fingerprint string `cbor:"0,keyasint"`
	Scheme      string `cbor:"1,keyasint"`
	Kind        string `cbor:"2,keyasint"`
	Comment     string `cbor:"3,keyasint,omitempty"`
	Public      []byte `cbor:"4,keyasint"`
}

// request is one agent request. Op selects the operation; the other fields
// are those the operation uses.
type request struct {
	Op          uint8       `cbor:"0,keyasint"`
	Fingerprint string      `cbor:"1,keyasint,omitempty"`
	Scheme      string      `cbor:"2,keyasint,omitempty"`
	Kind        string      `cbor:"3,keyasint,omitempty"`
	Comment     string      `cbor:"4,keyasint,omitempty"`
	Private     []byte      `cbor:"5,keyasint,omitempty"`
	Peer        []byte      `cbor:"6,keyasint,omitempty"`
	Ciphertext  []byte      `cbor:"7,keyasint,omitempty"`
	Dest        string      `cbor:"8,keyasint,omitempty"`
	Binding     Binding     `cbor:"9,keyasint,omitempty"`
	Constraints Constraints `cbor:"10,keyasint,omitempty"`
	Passphrase  []byte      `cbor:"11,keyasint,omitempty"`
}

// response is one agent reply. OK false carries Err; the rest are the
// operation's output.
type response struct {
	OK         bool           `cbor:"0,keyasint"`
	Err        string         `cbor:"1,keyasint,omitempty"`
	Secret     []byte         `cbor:"2,keyasint,omitempty"`
	Identities []IdentityInfo `cbor:"3,keyasint,omitempty"`
}

var (
	encMode = mustEnc()
	decMode = mustDec()
)

func mustEnc() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

func mustDec() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxMapPairs:       64,
		MaxArrayElements:  256,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// writeMessage writes a u32be-length-prefixed CBOR value. The encoding
// (which may carry a private key or a passphrase) is zeroed once written.
func writeMessage(w io.Writer, v any) error {
	b, err := encMode.Marshal(v)
	if err != nil {
		return err
	}
	defer util.ExplicitBzero(b)
	if len(b) > MaxMessage {
		return fmt.Errorf("agent: message of %d bytes exceeds %d", len(b), MaxMessage)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// readMessage reads one length-prefixed CBOR value into v. The body buffer
// grows with the bytes that actually arrive rather than being allocated at
// the announced length, so a length prefix alone pins no memory; each
// outgrown buffer and the final one are zeroed, since a request may carry
// a private key or a passphrase.
func readMessage(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n == 0 || n > MaxMessage {
		return fmt.Errorf("agent: message length %d", n)
	}
	b := make([]byte, 0, min(n, readChunk))
	defer func() { util.ExplicitBzero(b[:cap(b)]) }()
	for len(b) < n {
		if len(b) == cap(b) {
			grown := make([]byte, len(b), min(n, 2*cap(b)))
			copy(grown, b)
			util.ExplicitBzero(b)
			b = grown
		}
		m, err := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+m]
		if err != nil && len(b) < n {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return decMode.Unmarshal(b, v)
}
