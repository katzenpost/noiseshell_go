package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	cases := []struct {
		name string
		in   Instance
		want string
	}{
		{"pq default", Instance{Kind: KindPQNoise, KEM: "MLKEM768-X25519", Cipher: CipherChaChaPoly, Hash: HashBLAKE2b},
			"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b"},
		{"classical", Instance{Kind: KindNoise, NIKE: "x25519", Cipher: CipherChaChaPoly, Hash: HashBLAKE2b},
			"Noise_XX_x25519_ChaChaPoly_BLAKE2b"},
		{"aesgcm sha256", Instance{Kind: KindNoise, NIKE: "x448", Cipher: CipherAESGCM, Hash: HashSHA256},
			"Noise_XX_x448_AESGCM_SHA256"},
		{"case-insensitive lookup, canonical spelling out",
			Instance{Kind: KindPQNoise, KEM: "mlkem768-x25519", Cipher: CipherChaChaPoly, Hash: HashSHA512},
			"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_SHA512"},
		{"x448 hybrid kem", Instance{Kind: KindPQNoise, KEM: "MLKEM1024-X448", Cipher: CipherChaChaPoly, Hash: HashBLAKE2s},
			"Noise_pqXX_MLKEM1024-X448_ChaChaPoly_BLAKE2s"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.in.String()
			if err != nil {
				t.Fatalf("String: %v", err)
			}
			if got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
			back, err := Parse(c.in.Name, got)
			if err != nil {
				t.Fatalf("Parse(%q): %v", got, err)
			}
			again, _ := back.String()
			if again != got {
				t.Fatalf("round trip: %q != %q", again, got)
			}
		})
	}
}

func TestValidateErrors(t *testing.T) {
	ok := Instance{Kind: KindPQNoise, KEM: "MLKEM768-X25519", Cipher: CipherChaChaPoly, Hash: HashBLAKE2b}
	cases := []struct {
		name    string
		mutate  func(*Instance)
		mention string // substring the error must contain
	}{
		{"unknown kind", func(i *Instance) { i.Kind = "tls" }, KindNoise},
		{"pqnoise without kem", func(i *Instance) { i.KEM = "" }, "requires kem"},
		{"pqnoise with nike", func(i *Instance) { i.NIKE = "x25519" }, "does not take nike"},
		{"unknown kem lists valid", func(i *Instance) { i.KEM = "RSA" }, "MLKEM768-X25519"},
		{"noise without nike", func(i *Instance) { i.Kind = KindNoise; i.KEM = "" }, "requires nike"},
		{"unknown nike lists valid", func(i *Instance) { i.Kind = KindNoise; i.KEM = ""; i.NIKE = "p256" }, "x25519"},
		{"unknown cipher", func(i *Instance) { i.Cipher = "AESCBC" }, CipherAESGCM},
		{"unknown hash", func(i *Instance) { i.Hash = "MD5" }, HashSHA512},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := ok
			c.mutate(&in)
			err := in.Validate()
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
			if !strings.Contains(err.Error(), c.mention) {
				t.Fatalf("error %q does not mention %q", err, c.mention)
			}
			if _, err := in.String(); err == nil {
				t.Fatal("String must fail on an invalid instance")
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{
		"",
		"Noise_pqXX_MLKEM768-X25519_ChaChaPoly",
		"TLS_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
		"Noise_IK_x25519_ChaChaPoly_BLAKE2b", // pattern not selectable (D7)
		"Noise_pqXX_x25519_ChaChaPoly_MD5",
	} {
		if _, err := Parse("p", s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q): want ErrInvalid, got %v", s, err)
		}
	}
}

func TestPattern(t *testing.T) {
	if p := (Instance{Kind: KindPQNoise}).Pattern(); p != DefaultPQPattern {
		t.Fatalf("pqnoise pattern %q", p)
	}
	if p := (Instance{Kind: KindNoise}).Pattern(); p != DefaultClassicalPattern {
		t.Fatalf("noise pattern %q", p)
	}
}
