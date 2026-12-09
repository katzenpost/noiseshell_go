package agent

import (
	"errors"
	"testing"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

// TestHostConstraintsValidated: an add whose host list has duplicates or
// entries that contradict each other or the key is refused; a sound list
// is accepted.
func TestHostConstraintsValidated(t *testing.T) {
	nikeKey := genKey(t, keyfile.KindNIKE, "x25519")
	const (
		xx   = "Noise_XX_x25519_ChaChaPoly_BLAKE2b"
		xx2  = "Noise_XX_x25519_AESGCM_SHA256"
		pqXX = "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b"
		xxDH = "Noise_XX_x448_ChaChaPoly_BLAKE2b"
	)
	bad := map[string][]string{
		"duplicate host":          {"a.example:22", "a.example:22"},
		"same host, other case":   {"A.example:22", "a.example:22"},
		"same port, other digits": {"a.example:22", "a.example:022"},
		"duplicate protocol":      {xx, xx},
		"empty entry":             {""},
		"padded entry":            {" a.example:22"},
		"no port":                 {"a.example"},
		"port out of range":       {"a.example:65536"},
		"port zero":               {"a.example:0"},
		"kem protocol, nike key":  {pqXX},
		"other nike scheme":       {xxDH},
		"non-canonical protocol":  {"Noise_XX_X25519_ChaChaPoly_BLAKE2b"},
		"malformed protocol":      {"Noise_XX_x25519"},
	}
	for name, hosts := range bad {
		store := NewStore(nil)
		if _, err := store.Add(nikeKey.Kind, nikeKey.Scheme, "", nikeKey.Private, Constraints{Hosts: hosts}); !errors.Is(err, ErrBadConstraint) {
			t.Errorf("%s %q: %v", name, hosts, err)
		}
	}
	store := NewStore(nil)
	good := []string{"a.example:22", "b.example:22", "a.example:7447", "[::1]:22", xx, xx2}
	if _, err := store.Add(nikeKey.Kind, nikeKey.Scheme, "", nikeKey.Private, Constraints{Hosts: good}); err != nil {
		t.Fatalf("sound host list refused: %v", err)
	}
	kemKey := genKey(t, keyfile.KindKEM, "MLKEM768-X25519")
	if _, err := store.Add(kemKey.Kind, kemKey.Scheme, "", kemKey.Private, Constraints{Hosts: []string{pqXX}}); err != nil {
		t.Fatalf("pqXX constraint on its KEM key refused: %v", err)
	}
}
