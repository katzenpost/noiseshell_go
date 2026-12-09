package noise

import (
	"encoding/hex"
	"errors"
	"testing"

	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"github.com/katzenpost/nyquist"
	nycipher "github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/dh"
	nyhash "github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/pattern"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/protocol"
)

var x448Inst = protocol.Instance{Name: "xx448", Kind: protocol.KindNoise, NIKE: "x448", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

// lowOrderPoints returns low-order X25519 (size 32) or X448 (size 56)
// u-coordinates, every one of which yields the all-zero DH output.
func lowOrderPoints(t *testing.T, size int) map[string][]byte {
	t.Helper()
	ff := func(lo, mid byte, midAt int) []byte {
		b := make([]byte, size)
		for i := range b {
			b[i] = 0xff
		}
		b[0], b[midAt] = lo, mid
		return b
	}
	one := make([]byte, size)
	one[0] = 1
	pts := map[string][]byte{"zero": make([]byte, size), "one": one}
	switch size {
	case 32:
		o8, err := hex.DecodeString("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
		if err != nil {
			t.Fatal(err)
		}
		pts["order8"] = o8
		pts["p-1"] = ff(0xec, 0x7f, 31)
	case 56:
		pts["p-1"] = ff(0xfe, 0xfe, 28)
	}
	return pts
}

// wantDegenerate: a degenerate peer key is reported as such, and neither as
// a protocol mismatch (which would send the user looking for a
// configuration difference) nor as a local backend failure.
func wantDegenerate(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrDegeneratePeerKey) {
		t.Fatalf("%s: want ErrDegeneratePeerKey, got %v", what, err)
	}
	if errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("%s: degenerate key hidden as a protocol mismatch: %v", what, err)
	}
	var be *backendError
	if errors.As(err, &be) {
		t.Fatalf("%s: degenerate key reported as a backend error: %v", what, err)
	}
}

// TestLowOrderPeerEphemeral: an XX peer whose ephemeral is a low-order point
// makes the handshake fail at ee, on either side.
func TestLowOrderPeerEphemeral(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, x448Inst} {
		size := nikeschemes.ByName(inst.NIKE).PublicKeySize()
		for name, pt := range lowOrderPoints(t, size) {
			t.Run(inst.NIKE+"/"+name, func(t *testing.T) {
				// -> e (low order); the responder's ee fails.
				res, err := Responder(inst, staticFor(t, inst), nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := res.ReadMessage(pt); err != nil {
					t.Fatalf("-> e carries no DH: %v", err)
				}
				_, err = res.WriteMessage(nil)
				wantDegenerate(t, "responder", err)

				// <- e (low order), ee, ...; the initiator's ee fails.
				ini, err := Initiator(inst, staticFor(t, inst), nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				res, err = Responder(inst, staticFor(t, inst), nil)
				if err != nil {
					t.Fatal(err)
				}
				msg1, err := ini.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := res.ReadMessage(msg1); err != nil {
					t.Fatal(err)
				}
				msg2, err := res.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				copy(msg2, pt)
				_, err = ini.ReadMessage(msg2)
				wantDegenerate(t, "initiator", err)
			})
		}
	}
}

// lowOrderStatic is a nyquist static keypair whose public key is a
// low-order point: what a malicious peer that skips the check would use.
type lowOrderStatic struct {
	pub dh.PublicKey
}

func (k *lowOrderStatic) MarshalBinary() ([]byte, error) { return nil, errNotExportable }
func (k *lowOrderStatic) UnmarshalBinary([]byte) error   { return errNotExportable }
func (k *lowOrderStatic) DropPrivate()                   {}
func (k *lowOrderStatic) Public() dh.PublicKey           { return k.pub }
func (k *lowOrderStatic) DH(dh.PublicKey) ([]byte, error) {
	return make([]byte, len(k.pub.Bytes())), nil
}

// rawPeer is an unguarded nyquist handshake for inst whose static key is
// the low-order point pt.
func rawPeer(t *testing.T, inst protocol.Instance, pt []byte, initiator bool) *nyquist.HandshakeState {
	t.Helper()
	impl := dh.FromNIKE(nikeschemes.ByName(inst.NIKE))
	pub, err := impl.ParsePublicKey(pt)
	if err != nil {
		t.Fatal(err)
	}
	prologue, err := Prologue(inst, nil)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := nyquist.NewHandshake(&nyquist.HandshakeConfig{
		Protocol: &nyquist.Protocol{
			Pattern: pattern.FromString(inst.Pattern()),
			DH:      impl,
			Cipher:  nycipher.FromString(inst.Cipher),
			Hash:    nyhash.FromString(inst.Hash),
		},
		Prologue:    prologue,
		DH:          &nyquist.DHConfig{LocalStatic: &lowOrderStatic{pub: pub}},
		IsInitiator: initiator,
	})
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

// TestLowOrderPeerStatic: an XX peer whose static key is a low-order point
// makes the handshake fail at es (initiator) or se (responder). Both are
// computed with the local ephemeral, so the guard must cover it, not only
// the delegated static key.
func TestLowOrderPeerStatic(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, x448Inst} {
		size := nikeschemes.ByName(inst.NIKE).PublicKeySize()
		for name, pt := range lowOrderPoints(t, size) {
			t.Run(inst.NIKE+"/"+name, func(t *testing.T) {
				// Malicious responder.
				ini, err := Initiator(inst, staticFor(t, inst), nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				peer := rawPeer(t, inst, pt, false)
				msg1, err := ini.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := peer.ReadMessage(nil, msg1); err != nil {
					t.Fatal(err)
				}
				msg2, err := peer.WriteMessage(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				_, err = ini.ReadMessage(msg2)
				wantDegenerate(t, "initiator", err)

				// Malicious initiator.
				peer = rawPeer(t, inst, pt, true)
				res, err := Responder(inst, staticFor(t, inst), nil)
				if err != nil {
					t.Fatal(err)
				}
				msg1, err = peer.WriteMessage(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := res.ReadMessage(msg1); err != nil {
					t.Fatal(err)
				}
				msg2, err = res.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := peer.ReadMessage(nil, msg2); err != nil {
					t.Fatal(err)
				}
				msg3, err := peer.WriteMessage(nil, nil)
				if !errors.Is(err, nyquist.ErrDone) {
					t.Fatal(err)
				}
				_, err = res.ReadMessage(msg3)
				wantDegenerate(t, "responder", err)
			})
		}
	}
}

// zeroNIKE is a backend that returns the all-zero secret, as an agent
// computing DH with a low-order peer key does.
type zeroNIKE struct{ agent.NIKEBackend }

func (z zeroNIKE) DH(peer []byte) ([]byte, error) { return make([]byte, len(peer)), nil }

// TestRemoteDHRejectsZero: the delegated static DH rejects an all-zero
// secret from the backend.
func TestRemoteDHRejectsZero(t *testing.T) {
	b := zeroNIKE{staticFor(t, xxInst).(agent.NIKEBackend)}
	impl := dh.FromNIKE(nikeschemes.ByName(xxInst.NIKE))
	r, err := newRemoteDH(impl, b)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.DH(r.Public())
	wantDegenerate(t, "remoteDH", err)
}
