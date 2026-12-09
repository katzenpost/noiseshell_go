package noise

import (
	"errors"
	"fmt"
	"io"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/util"
	"github.com/katzenpost/nyquist/dh"

	"github.com/katzenpost/noiseshell_go/agent"
)

// errNotExportable is returned when nyquist asks a delegated static key
// for its private bytes; nothing in the XX and pqXX code paths does.
var errNotExportable = errors.New("noise: delegated static key is not exportable")

// backendError marks an error from the local key backend (for example an
// agent refusing), so the handshake does not report it as a protocol
// mismatch.
type backendError struct{ err error }

func (e *backendError) Error() string { return "noise: static key backend: " + e.err.Error() }
func (e *backendError) Unwrap() error { return e.err }

// remoteDH is a nyquist dh.Keypair whose DH goes through an agent.NIKEBackend.
// nyquist invokes Keypair.DH for the es, se and ss tokens, so this is the
// hook the plan asks for; nyquist needs no change on the DH side.
type remoteDH struct {
	backend agent.NIKEBackend
	pub     dh.PublicKey
}

func newRemoteDH(impl dh.DH, b agent.NIKEBackend) (*remoteDH, error) {
	pub, err := impl.ParsePublicKey(b.Public())
	if err != nil {
		return nil, fmt.Errorf("%w: static public key: %v", ErrKeyMismatch, err)
	}
	return &remoteDH{backend: b, pub: pub}, nil
}

func (r *remoteDH) MarshalBinary() ([]byte, error) { return nil, errNotExportable }
func (r *remoteDH) UnmarshalBinary([]byte) error   { return errNotExportable }
func (r *remoteDH) DropPrivate()                   {}
func (r *remoteDH) Public() dh.PublicKey           { return r.pub }

func (r *remoteDH) DH(peer dh.PublicKey) ([]byte, error) {
	out, err := r.backend.DH(peer.Bytes())
	if err != nil {
		return nil, &backendError{err}
	}
	return rejectDegenerate(out)
}

// rejectDegenerate fails an all-zero DH output, which hpqc's DeriveSecret
// returns for a low-order peer key and which nyquist (up to v0.0.13) mixes
// into the chaining key unchecked. Defence in depth until a nyquist release
// rejects it itself; afterwards nyquist's dh.ErrDegenerateSecret should be
// mapped to ErrDegeneratePeerKey here too.
func rejectDegenerate(ss []byte) ([]byte, error) {
	if util.CtIsZero(ss) {
		return nil, ErrDegeneratePeerKey
	}
	return ss, nil
}

// guardedDH wraps the nyquist DH so that the ephemeral keypairs it makes
// also reject a degenerate output: in XX the ee token, the initiator's es
// and the responder's se are computed with the local ephemeral, so a guard
// on remoteDH alone would miss a low-order peer static key.
//
// Public keys are not validated at parse time: RFC 7748 decodeUCoordinate
// accepts any encoding (X25519 masks bit 255, both reduce mod p), so a
// non-canonical encoding of a low-order point is caught here by its
// all-zero output, and one of a valid point is accepted as that point
// (TestNonCanonicalValidKey).
type guardedDH struct{ dh.DH }

func (g guardedDH) GenerateKeypair(rng io.Reader) (dh.Keypair, error) {
	kp, err := g.DH.GenerateKeypair(rng)
	if err != nil {
		return nil, err
	}
	return guardedKeypair{kp}, nil
}

func (g guardedDH) ParsePrivateKey(data []byte) (dh.Keypair, error) {
	kp, err := g.DH.ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	return guardedKeypair{kp}, nil
}

type guardedKeypair struct{ dh.Keypair }

func (k guardedKeypair) DH(peer dh.PublicKey) ([]byte, error) {
	ss, err := k.Keypair.DH(peer)
	if err != nil {
		return nil, err
	}
	return rejectDegenerate(ss)
}

// delegatingKEM wraps an hpqc kem.Scheme so that Decapsulate with a
// remoteKEM private key goes to the agent.KEMBackend and everything else
// (ephemeral generation, ephemeral decapsulation, public key parsing,
// sizes) goes to the real scheme. nyquist decapsulates the static key via
// privateKey.Scheme().Decapsulate(privateKey, ct) and has no interface for
// a static decapsulator, so the scheme is the only seam; the Protocol's KEM
// must be this wrapper. docs/spec/README.md records the nyquist change
// that would make this wrapper unnecessary.
type delegatingKEM struct {
	kem.Scheme
}

func (d *delegatingKEM) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	if r, ok := sk.(*remoteKEM); ok {
		out, err := r.backend.Decapsulate(ct)
		if err != nil {
			return nil, &backendError{err}
		}
		return out, nil
	}
	return d.Scheme.Decapsulate(sk, ct)
}

// remoteKEM is the kem.PrivateKey standing in for the delegated static key.
type remoteKEM struct {
	scheme  *delegatingKEM
	backend agent.KEMBackend
	pub     kem.PublicKey
}

func newRemoteKEM(d *delegatingKEM, b agent.KEMBackend) (*remoteKEM, error) {
	pub, err := d.Scheme.UnmarshalBinaryPublicKey(b.Public())
	if err != nil {
		return nil, fmt.Errorf("%w: static public key: %v", ErrKeyMismatch, err)
	}
	return &remoteKEM{scheme: d, backend: b, pub: pub}, nil
}

func (r *remoteKEM) MarshalBinary() ([]byte, error) { return nil, errNotExportable }
func (r *remoteKEM) Scheme() kem.Scheme             { return r.scheme }
func (r *remoteKEM) Equal(o kem.PrivateKey) bool    { return o == kem.PrivateKey(r) }
func (r *remoteKEM) Public() kem.PublicKey          { return r.pub }
