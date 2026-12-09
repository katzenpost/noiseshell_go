package agent

import (
	"fmt"

	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/combiner"
	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
)

// NIKEAsKEM presents a NIKEBackend as a KEMBackend by the hashed-ElGamal
// construction hpqc's kem/adapter uses (PLAN 5.1): a ciphertext is an
// ephemeral public key, the shared secret is DH with the static key, and
// the KEM shared key is PRF(secret, static public, ephemeral public). The
// result is wire-compatible with a software adapter.FromNIKE over the same
// NIKE, so one leg of a hybrid key can live behind a NIKEBackend while the
// others are software. The DH runs on the backend (an agent, a token); the
// PRF runs here.
func NIKEAsKEM(b NIKEBackend) (KEMBackend, error) {
	scheme := nikeschemes.ByName(b.Scheme())
	if scheme == nil {
		return nil, fmt.Errorf("%w: nike %q", ErrBadScheme, b.Scheme())
	}
	return &nikeAsKEM{backend: b, prf: adapter.BLAKE2bXOF, keySize: scheme.PublicKeySize()}, nil
}

type nikeAsKEM struct {
	backend NIKEBackend
	prf     adapter.PRF
	keySize int
}

func (n *nikeAsKEM) Scheme() string { return n.backend.Scheme() }
func (n *nikeAsKEM) Public() []byte { return n.backend.Public() }

func (n *nikeAsKEM) Decapsulate(ephemeral []byte) ([]byte, error) {
	secret, err := n.backend.DH(ephemeral)
	if err != nil {
		return nil, err
	}
	return n.prf.Derive(secret, n.backend.Public(), ephemeral, n.keySize)
}

// Combine builds a hybrid KEMBackend from independent legs with hpqc's
// split-PRF combiner (PLAN 5.1): decapsulation splits the ciphertext by
// each leg's size, decapsulates each leg on its own backend, and combines
// the secrets. The MVP ships every leg as software, but the seam is here
// so a leg can later live in a different holder (a token, a remote KMS)
// without a wire change. name is the composite scheme's canonical name.
func Combine(name string, legs ...KEMBackend) (KEMBackend, error) {
	if len(legs) == 0 {
		return nil, fmt.Errorf("%w: a hybrid needs at least one leg", ErrBadScheme)
	}
	sizes := make([]int, len(legs))
	public := []byte{}
	for i, leg := range legs {
		s := kemschemes.ByName(leg.Scheme())
		if s == nil {
			return nil, fmt.Errorf("%w: kem %q", ErrBadScheme, leg.Scheme())
		}
		sizes[i] = s.CiphertextSize()
		public = append(public, leg.Public()...)
	}
	return &combined{name: name, legs: legs, sizes: sizes, public: public}, nil
}

type combined struct {
	name   string
	legs   []KEMBackend
	sizes  []int
	public []byte
}

func (c *combined) Scheme() string { return c.name }
func (c *combined) Public() []byte { return c.public }

func (c *combined) Decapsulate(ct []byte) ([]byte, error) {
	total := 0
	for _, n := range c.sizes {
		total += n
	}
	if len(ct) != total {
		return nil, fmt.Errorf("agent: combined ciphertext is %d bytes, want %d", len(ct), total)
	}
	secrets := make([][]byte, len(c.legs))
	cts := make([][]byte, len(c.legs))
	off := 0
	for i, leg := range c.legs {
		cts[i] = ct[off : off+c.sizes[i]]
		off += c.sizes[i]
		s, err := leg.Decapsulate(cts[i])
		if err != nil {
			return nil, err
		}
		secrets[i] = s
	}
	return combiner.SplitPRF(secrets, cts)
}

// Wipe wipes the wrapped backend.
func (n *nikeAsKEM) Wipe() { wipe(n.backend) }

// Wipe wipes every leg.
func (c *combined) Wipe() {
	for _, leg := range c.legs {
		wipe(leg)
	}
}

func wipe(b Backend) {
	if w, ok := b.(Wiper); ok {
		w.Wipe()
	}
}
