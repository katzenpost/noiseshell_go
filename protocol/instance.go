package protocol

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
)

// Instance is the [protocol] TOML table. It is a concrete type: a second
// implementation would be a different protocol (PLAN section 7a).
type Instance struct {
	// Name is the human label used by [[host]] and [[listener]] entries.
	Name string `toml:"name"`
	// Kind is KindPQNoise or KindNoise.
	Kind string `toml:"kind"`
	// KEM is an hpqc kem/schemes name; required for KindPQNoise.
	KEM string `toml:"kem,omitempty"`
	// NIKE is an hpqc nike/schemes name; required for KindNoise.
	NIKE string `toml:"nike,omitempty"`
	// Cipher is one of Ciphers.
	Cipher string `toml:"cipher"`
	// Hash is one of Hashes.
	Hash string `toml:"hash"`
}

// ErrInvalid is wrapped by every validation error.
var ErrInvalid = errors.New("invalid protocol instance")

// Validate checks the instance against the rules in PLAN section 3.2: the
// kind requires a KEM (pqnoise) or a NIKE (noise), the scheme must resolve
// in hpqc's registry, and cipher and hash must be known Noise names.
func (in Instance) Validate() error {
	switch in.Kind {
	case KindPQNoise:
		if in.KEM == "" {
			return fmt.Errorf("%w: kind %q requires kem", ErrInvalid, in.Kind)
		}
		if in.NIKE != "" {
			return fmt.Errorf("%w: kind %q does not take nike", ErrInvalid, in.Kind)
		}
		if kemschemes.ByName(in.KEM) == nil {
			return unknownName("kem", in.KEM, KEMNames())
		}
	case KindNoise:
		if in.NIKE == "" {
			return fmt.Errorf("%w: kind %q requires nike", ErrInvalid, in.Kind)
		}
		if in.KEM != "" {
			return fmt.Errorf("%w: kind %q does not take kem", ErrInvalid, in.Kind)
		}
		if nikeschemes.ByName(in.NIKE) == nil {
			return unknownName("nike", in.NIKE, NIKENames())
		}
	default:
		return unknownName("kind", in.Kind, Kinds)
	}
	if !contains(Ciphers, in.Cipher) {
		return unknownName("cipher", in.Cipher, Ciphers)
	}
	if !contains(Hashes, in.Hash) {
		return unknownName("hash", in.Hash, Hashes)
	}
	return nil
}

// Pattern returns the Noise handshake pattern name selected by the kind.
func (in Instance) Pattern() string {
	if in.Kind == KindPQNoise {
		return DefaultPQPattern
	}
	return DefaultClassicalPattern
}

// Scheme returns the KEM or NIKE name, whichever the kind uses, with the
// registry's canonical spelling. The instance must be valid.
func (in Instance) Scheme() string {
	if in.Kind == KindPQNoise {
		return kemschemes.ByName(in.KEM).Name()
	}
	return nikeschemes.ByName(in.NIKE).Name()
}

// String returns the canonical protocol string, or an error if the
// instance does not validate.
func (in Instance) String() (string, error) {
	if err := in.Validate(); err != nil {
		return "", err
	}
	fields := []string{stringPrefix, in.Pattern(), in.Scheme(), in.Cipher, in.Hash}
	return strings.Join(fields, stringSeparator), nil
}

// Parse turns a canonical protocol string back into an Instance with the
// given name. Only the two default patterns are accepted (D7).
func Parse(name, s string) (Instance, error) {
	fields := strings.Split(s, stringSeparator)
	if len(fields) != stringFields || fields[0] != stringPrefix {
		return Instance{}, fmt.Errorf("%w: %q is not Noise_<pattern>_<scheme>_<cipher>_<hash>", ErrInvalid, s)
	}
	in := Instance{Name: name, Cipher: fields[3], Hash: fields[4]}
	switch fields[1] {
	case DefaultPQPattern:
		in.Kind, in.KEM = KindPQNoise, fields[2]
	case DefaultClassicalPattern:
		in.Kind, in.NIKE = KindNoise, fields[2]
	default:
		return Instance{}, unknownName("pattern", fields[1], []string{DefaultPQPattern, DefaultClassicalPattern})
	}
	if err := in.Validate(); err != nil {
		return Instance{}, err
	}
	return in, nil
}

// KEMNames returns the hpqc KEM scheme names, sorted.
func KEMNames() []string {
	all := kemschemes.All()
	names := make([]string, 0, len(all))
	for _, s := range all {
		names = append(names, s.Name())
	}
	sort.Strings(names)
	return names
}

// NIKENames returns the hpqc NIKE scheme names, sorted.
func NIKENames() []string {
	all := nikeschemes.All()
	names := make([]string, 0, len(all))
	for _, s := range all {
		names = append(names, s.Name())
	}
	sort.Strings(names)
	return names
}

func unknownName(field, got string, valid []string) error {
	return fmt.Errorf("%w: unknown %s %q; valid: %s", ErrInvalid, field, got, strings.Join(valid, ", "))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
