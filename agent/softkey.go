package agent

import (
	"errors"
	"fmt"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/nike"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// ErrSoftKey wraps softkey construction errors.
var ErrSoftKey = errors.New("agent: softkey")

// SoftKey is the in-process BackendSoftKey: the decrypted key lives in this
// process's memory. It returns a NIKEBackend or a KEMBackend by the key's
// kind. Phase 3 adds the agent-socket backend behind the same interfaces.
func SoftKey(k *keyfile.Key) (Backend, error) {
	switch k.Kind {
	case keyfile.KindNIKE:
		s, priv, err := k.NIKE()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSoftKey, err)
		}
		return &softNIKE{scheme: s, priv: priv, pub: s.DerivePublicKey(priv).Bytes()}, nil
	case keyfile.KindKEM:
		s, priv, err := k.KEM()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSoftKey, err)
		}
		pub, err := priv.Public().MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSoftKey, err)
		}
		return &softKEM{scheme: s, priv: priv, pub: pub}, nil
	}
	return nil, fmt.Errorf("%w: unknown key kind %q", ErrSoftKey, k.Kind)
}

type softNIKE struct {
	scheme nike.Scheme
	priv   nike.PrivateKey
	pub    []byte
}

func (s *softNIKE) Scheme() string { return s.scheme.Name() }
func (s *softNIKE) Public() []byte { return s.pub }

func (s *softNIKE) DH(peer []byte) ([]byte, error) {
	pk, err := s.scheme.UnmarshalBinaryPublicKey(peer)
	if err != nil {
		return nil, fmt.Errorf("%w: peer public key: %v", ErrSoftKey, err)
	}
	return s.scheme.DeriveSecret(s.priv, pk), nil
}

type softKEM struct {
	scheme kem.Scheme
	priv   kem.PrivateKey
	pub    []byte
}

func (s *softKEM) Scheme() string { return s.scheme.Name() }
func (s *softKEM) Public() []byte { return s.pub }

func (s *softKEM) Decapsulate(ct []byte) ([]byte, error) {
	return s.scheme.Decapsulate(s.priv, ct)
}

// Wipe zeroes the NIKE private key (hpqc's PrivateKey.Reset).
func (s *softNIKE) Wipe() {
	if s.priv != nil {
		s.priv.Reset()
	}
}

// Wipe zeroes the KEM private key where its hpqc type can (a Reset
// method) and drops the reference. hpqc's kem.PrivateKey has no Reset in
// its interface and its scheme types do not implement one, so for most
// KEM schemes the expanded private key stays in memory until the garbage
// collector reuses it; the agent zeroes the seed it was derived from.
func (s *softKEM) Wipe() {
	if r, ok := s.priv.(interface{ Reset() }); ok {
		r.Reset()
	}
	s.priv = nil
}
