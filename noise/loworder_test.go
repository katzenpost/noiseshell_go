package noise

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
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

// leBytes is n as a size-byte little-endian field encoding.
func leBytes(n *big.Int, size int) []byte {
	b := n.FillBytes(make([]byte, size))
	slices.Reverse(b)
	return b
}

// fieldPrime is the X25519 (size 32) or X448 (size 56) field prime.
func fieldPrime(size int) *big.Int {
	one := big.NewInt(1)
	if size == 32 {
		return new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(one, 448), new(big.Int).Lsh(one, 224))
	return p.Sub(p, one)
}

// lowOrderPoints returns X25519 (size 32) or X448 (size 56) public key
// encodings every one of which yields the all-zero DH output: the
// low-order u-coordinates 0, 1, p-1 (and for X25519 the two order-8
// points), and the non-canonical encodings that decode to one of them.
// RFC 7748 decodeUCoordinate accepts every byte string: X25519 masks bit
// 255 and both functions reduce the u-coordinate mod p, so u+p (where it
// still fits) and, for X25519, u with bit 255 set are the same point.
func lowOrderPoints(t *testing.T, size int) map[string][]byte {
	t.Helper()
	p := fieldPrime(size)
	pts := map[string][]byte{
		"zero": make([]byte, size),
		"one":  leBytes(big.NewInt(1), size),
		"p-1":  leBytes(new(big.Int).Sub(p, big.NewInt(1)), size),
		"p":    leBytes(p, size),                                  // non-canonical 0
		"p+1":  leBytes(new(big.Int).Add(p, big.NewInt(1)), size), // non-canonical 1
	}
	if size == 32 {
		for name, h := range map[string]string{
			"order8a": "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
			"order8b": "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		} {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			pts[name] = b
		}
		// Bit 255 set: decodeUCoordinate masks it, so these are the
		// low-order points above again.
		for _, name := range []string{"zero", "one", "p-1", "order8a", "order8b"} {
			b := slices.Clone(pts[name])
			b[31] |= 0x80
			pts[name+"|msb"] = b
		}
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

// TestGuardedDHLowOrder: the guarded DH the handshake uses parses every
// low-order encoding (parsing does not validate points; the guard is on the
// DH output) and every keypair it hands out, generated or parsed, rejects
// the DH with it.
func TestGuardedDHLowOrder(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, x448Inst} {
		scheme := nikeschemes.ByName(inst.NIKE)
		impl := guardedDH{dh.FromNIKE(scheme)}
		for name, pt := range lowOrderPoints(t, scheme.PublicKeySize()) {
			t.Run(inst.NIKE+"/"+name, func(t *testing.T) {
				pub, err := impl.ParsePublicKey(pt)
				if err != nil {
					t.Fatalf("ParsePublicKey: %v", err)
				}
				gen, err := impl.GenerateKeypair(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				_, err = gen.DH(pub)
				wantDegenerate(t, "GenerateKeypair", err)

				raw, err := gen.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := impl.ParsePrivateKey(raw)
				if err != nil {
					t.Fatal(err)
				}
				_, err = parsed.DH(pub)
				wantDegenerate(t, "ParsePrivateKey", err)
			})
		}
	}
}

// forgedKeypair is a real keypair that announces pub as its public key:
// what a malicious peer that skips the check sends.
type forgedKeypair struct {
	dh.Keypair
	pub dh.PublicKey
}

func (k forgedKeypair) Public() dh.PublicKey { return k.pub }

// forgedPeer is an unguarded nyquist XX handshake for inst whose ephemeral
// (static if static is set) announces the encoding pt and computes its DHs
// with priv, a fresh key if nil. For a low-order pt the peer's DH results
// do not matter: our side fails on its own DH before using them.
func forgedPeer(t *testing.T, inst protocol.Instance, pt []byte, priv dh.Keypair, static, initiator bool) *nyquist.HandshakeState {
	t.Helper()
	impl := dh.FromNIKE(nikeschemes.ByName(inst.NIKE))
	pub, err := impl.ParsePublicKey(pt)
	if err != nil {
		t.Fatal(err)
	}
	gen := func() dh.Keypair {
		kp, err := impl.GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return kp
	}
	if priv == nil {
		priv = gen()
	}
	dhc := &nyquist.DHConfig{LocalStatic: gen(), LocalEphemeral: gen()}
	if static {
		dhc.LocalStatic = forgedKeypair{priv, pub}
	} else {
		dhc.LocalEphemeral = forgedKeypair{priv, pub}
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
		DH:          dhc,
		IsInitiator: initiator,
	})
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

// runAgainstForged runs a full XX handshake between our Initiator or
// Responder and peer, returning at the first error on our side (nil once
// it completes). A failure on the peer's side is fatal.
func runAgainstForged(t *testing.T, inst protocol.Instance, peer *nyquist.HandshakeState, weInitiate bool) (*Handshake, error) {
	t.Helper()
	var (
		us  *Handshake
		err error
	)
	if weInitiate {
		us, err = Initiator(inst, staticFor(t, inst), nil, nil)
	} else {
		us, err = Responder(inst, staticFor(t, inst), nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	ourTurn := weInitiate
	for i := range 3 {
		if ourTurn {
			msg, err := us.WriteMessage(nil)
			if err != nil {
				return us, err
			}
			if _, err := peer.ReadMessage(nil, msg); err != nil && !errors.Is(err, nyquist.ErrDone) {
				t.Fatalf("peer reading message %d: %v", i+1, err)
			}
		} else {
			msg, err := peer.WriteMessage(nil, nil)
			if err != nil && !errors.Is(err, nyquist.ErrDone) {
				t.Fatalf("peer writing message %d: %v", i+1, err)
			}
			if _, err := us.ReadMessage(msg); err != nil {
				return us, err
			}
		}
		ourTurn = !ourTurn
	}
	if !us.Done() {
		t.Fatal("handshake did not complete")
	}
	return us, nil
}

// TestLowOrderPeerKey: in a full XX handshake through the real guarded DH,
// a peer whose ephemeral (caught at ee) or static (caught at es on the
// initiator and se on the responder, both computed with our ephemeral, so
// the guard on the delegated static alone would miss them) is a low-order
// encoding fails the handshake with ErrDegeneratePeerKey, on either side.
func TestLowOrderPeerKey(t *testing.T) {
	for _, inst := range []protocol.Instance{xxInst, x448Inst} {
		size := nikeschemes.ByName(inst.NIKE).PublicKeySize()
		for name, pt := range lowOrderPoints(t, size) {
			for _, static := range []bool{false, true} {
				for _, weInitiate := range []bool{true, false} {
					which := map[bool]string{false: "ephemeral", true: "static"}[static]
					role := map[bool]string{true: "initiator", false: "responder"}[weInitiate]
					t.Run(inst.NIKE+"/"+name+"/"+which+"/"+role, func(t *testing.T) {
						peer := forgedPeer(t, inst, pt, nil, static, !weInitiate)
						_, err := runAgainstForged(t, inst, peer, weInitiate)
						wantDegenerate(t, role, err)
					})
				}
			}
		}
	}
}

// TestNonCanonicalValidKey documents what the guard deliberately accepts:
// an X25519 encoding of a valid point with bit 255 set, or u+p where that
// fits in 255 bits, decodes (RFC 7748 decodeUCoordinate) to the canonical
// point and gives the same non-zero secret, so the handshake completes.
// Only the holder of the private key can use such an encoding for its own
// key, so it is no attack; PeerStatic is then the encoding the peer sent.
func TestNonCanonicalValidKey(t *testing.T) {
	impl := guardedDH{dh.FromNIKE(nikeschemes.ByName(xxInst.NIKE))}
	kp, err := impl.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := func(b []byte) []byte {
		pub, err := impl.ParsePublicKey(b)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := kp.DH(pub)
		if err != nil {
			t.Fatalf("%x: %v", b, err)
		}
		return ss
	}
	nine := leBytes(big.NewInt(9), 32)
	nineMSB := slices.Clone(nine)
	nineMSB[31] |= 0x80
	ninePlusP := leBytes(new(big.Int).Add(fieldPrime(32), big.NewInt(9)), 32)
	base := secret(nine)
	for _, b := range [][]byte{nineMSB, ninePlusP} {
		if !bytes.Equal(secret(b), base) {
			t.Fatalf("%x: secret differs from the canonical encoding's", b)
		}
	}

	for _, static := range []bool{false, true} {
		for _, weInitiate := range []bool{true, false} {
			peerKey, err := impl.GenerateKeypair(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			enc := peerKey.Public().Bytes()
			enc[31] |= 0x80
			peer := forgedPeer(t, xxInst, enc, peerKey, static, !weInitiate)
			us, err := runAgainstForged(t, xxInst, peer, weInitiate)
			if err != nil {
				t.Fatalf("static=%v initiator=%v: %v", static, weInitiate, err)
			}
			if static && !bytes.Equal(us.Session().PeerStatic, enc) {
				t.Fatalf("PeerStatic %x, want the encoding sent %x", us.Session().PeerStatic, enc)
			}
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
