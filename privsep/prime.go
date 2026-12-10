package privsep

import (
	"fmt"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// primeScheme runs the instance's KEM or NIKE once, before a role enters
// its sandbox, so a primitive that acquires a resource lazily gets it
// while it still can. highctidh, for one, opens /dev/urandom on first use
// outside Linux and exit(1)s when the open fails, which capability mode
// forbids; the descriptor it keeps stays readable afterwards.
//
// A KEM is primed by encapsulating to hostPublic, the server's own host
// key (whose scheme every listener's protocol matches): no key
// generation, which for Classic McEliece takes seconds.
func primeScheme(in protocol.Instance, hostPublic []byte) error {
	switch in.Kind {
	case protocol.KindPQNoise:
		s := kemschemes.ByName(in.KEM)
		if s == nil {
			return fmt.Errorf("privsep: prime: unknown kem %q", in.KEM)
		}
		pk, err := s.UnmarshalBinaryPublicKey(hostPublic)
		if err != nil {
			return fmt.Errorf("privsep: prime %s: host key: %w", in.KEM, err)
		}
		if _, _, err := s.Encapsulate(pk); err != nil {
			return fmt.Errorf("privsep: prime %s: %w", in.KEM, err)
		}
	case protocol.KindNoise:
		s := nikeschemes.ByName(in.NIKE)
		if s == nil {
			return fmt.Errorf("privsep: prime: unknown nike %q", in.NIKE)
		}
		pk, sk, err := s.GenerateKeyPair()
		if err != nil {
			return fmt.Errorf("privsep: prime %s: %w", in.NIKE, err)
		}
		s.DeriveSecret(sk, pk)
	}
	return nil
}
