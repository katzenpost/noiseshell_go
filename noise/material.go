package noise

import (
	"errors"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// Material is a completed handshake's result in transferable form, for
// handing a session from the process that ran the handshake to the one
// that uses it (PLAN section 4 step 4). It is only valid while no record
// has been encrypted: Import starts every nonce at zero.
type Material struct {
	Instance      protocol.Instance `cbor:"0,keyasint"`
	Initiator     bool              `cbor:"1,keyasint"`
	HandshakeHash []byte            `cbor:"2,keyasint"`
	PeerStatic    []byte            `cbor:"3,keyasint"`
	K1            []byte            `cbor:"4,keyasint"`
	K2            []byte            `cbor:"5,keyasint"`
}

// ErrMaterialUsed is an Export after a record was sent or received on the
// control stream, whose nonces the importer could not reproduce.
var ErrMaterialUsed = errors.New("noise: session already used; its material cannot be exported")

// Export copies the session's secrets out. The session stays usable;
// Reset it once the material has gone where it is going.
func (s *Session) Export() (*Material, error) {
	if len(s.k1) != KeySize || len(s.k2) != KeySize {
		return nil, ErrSession
	}
	if s.Send.Nonce() != 0 || s.Recv.Nonce() != 0 {
		return nil, ErrMaterialUsed
	}
	return &Material{
		Instance:      s.Instance,
		Initiator:     s.Initiator,
		HandshakeHash: append([]byte(nil), s.HandshakeHash...),
		PeerStatic:    append([]byte(nil), s.PeerStatic...),
		K1:            append([]byte(nil), s.k1...),
		K2:            append([]byte(nil), s.k2...),
	}, nil
}

// Import rebuilds a Session from exported material. The material's keys
// are copied; Zero it afterwards.
func Import(m *Material) (*Session, error) {
	if err := m.Instance.Validate(); err != nil {
		return nil, err
	}
	if len(m.K1) != KeySize || len(m.K2) != KeySize {
		return nil, ErrKeySize
	}
	ciph, _, err := primitives(m.Instance)
	if err != nil {
		return nil, err
	}
	s := &Session{
		Instance:      m.Instance,
		Initiator:     m.Initiator,
		HandshakeHash: append([]byte(nil), m.HandshakeHash...),
		PeerStatic:    append([]byte(nil), m.PeerStatic...),
		cipher:        ciph,
		k1:            append([]byte(nil), m.K1...),
		k2:            append([]byte(nil), m.K2...),
	}
	if s.Send, err = StreamCipher(s, ControlStreamID, Send); err != nil {
		return nil, err
	}
	if s.Recv, err = StreamCipher(s, ControlStreamID, Recv); err != nil {
		s.Send.Reset()
		return nil, err
	}
	return s, nil
}

// Zero wipes the keys.
func (m *Material) Zero() {
	util.ExplicitBzero(m.K1)
	util.ExplicitBzero(m.K2)
	m.K1, m.K2 = nil, nil
}
