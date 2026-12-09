package noise

import (
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/blake2b"
)

// Direction of a stream cipher relative to this side of the session.
type Direction int

const (
	// Send encrypts what this side writes.
	Send Direction = iota
	// Recv decrypts what the peer writes.
	Recv
)

// ErrSession is a Session whose keys were reset.
var ErrSession = errors.New("noise: session keys are gone")

// StreamCipher derives the cipher state for one direction of one stream
// (PLAN D1). Stream ControlStreamID uses the Split keys directly: k1 for
// initiator-to-responder, k2 for responder-to-initiator. Every other stream
// uses
//
//	key = BLAKE2b-256(key = k_dir, msg = StreamLabel || u64be(streamID))
//
// where k_dir is the Split key of the same wire direction. The nonce
// starts at 0 for every stream; streams rekey independently.
func StreamCipher(s *Session, streamID uint64, dir Direction) (*CipherState, error) {
	k := s.k1
	if s.Initiator == (dir == Recv) {
		k = s.k2
	}
	if len(k) != KeySize {
		return nil, ErrSession
	}
	if streamID == ControlStreamID {
		return newCipherState(s.cipher, k)
	}
	return newCipherState(s.cipher, DeriveStreamKey(k, streamID))
}

// DeriveStreamKey is the raw derivation StreamCipher applies for
// streamID != ControlStreamID.
func DeriveStreamKey(splitKey []byte, streamID uint64) []byte {
	h, err := blake2b.New256(splitKey)
	if err != nil {
		panic(err)
	}
	h.Write([]byte(StreamLabel))
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], streamID)
	h.Write(id[:])
	return h.Sum(nil)
}
