package keyfile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"github.com/katzenpost/hpqc/kem"
	kempem "github.com/katzenpost/hpqc/kem/pem"
	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	"github.com/katzenpost/hpqc/nike"
	nikepem "github.com/katzenpost/hpqc/nike/pem"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

// Errors. ErrPassphrase is the AEAD failing to open, which is what a wrong
// passphrase and a tampered header both look like; ErrFormat is a header
// that is malformed, unsupported or over the KDF caps.
var (
	ErrPassphrase = errors.New("keyfile: wrong passphrase or corrupted key file")
	ErrFormat     = errors.New("keyfile: malformed key file")
)

// Key is a decrypted key pair. Private is the raw NIKE private key
// (KindNIKE) or the KEM DeriveKeyPair seed (KindKEM).
type Key struct {
	Kind    string
	Scheme  string
	Public  []byte
	Private []byte
	Comment string
}

// KDFParams are the tunable Argon2id parameters. Zero fields mean the
// defaults.
type KDFParams struct {
	Time      uint32 `json:"t"`
	MemoryKiB uint32 `json:"m_kib"`
	Threads   uint32 `json:"p"`
}

// DefaultKDF returns the RFC 9106 second recommended parameter set.
func DefaultKDF() KDFParams {
	return KDFParams{Time: DefaultArgon2Time, MemoryKiB: DefaultArgon2MemoryKiB, Threads: DefaultArgon2Threads}
}

func (p KDFParams) withDefaults() KDFParams {
	d := DefaultKDF()
	if p.Time == 0 {
		p.Time = d.Time
	}
	if p.MemoryKiB == 0 {
		p.MemoryKiB = d.MemoryKiB
	}
	if p.Threads == 0 {
		p.Threads = d.Threads
	}
	return p
}

// KDF is the kdf map of the header.
type KDF struct {
	Name string `cbor:"name"`
	Salt []byte `cbor:"salt"`
	T    uint32 `cbor:"t"`
	MKiB uint32 `cbor:"m_kib"`
	P    uint32 `cbor:"p"`
}

// Header is every cleartext field; its deterministic CBOR encoding is the
// AEAD associated data.
type Header struct {
	V       int    `cbor:"v"`
	Kind    string `cbor:"kind"`
	Scheme  string `cbor:"scheme"`
	Pub     []byte `cbor:"pub"`
	Comment string `cbor:"comment"`
	KDF     KDF    `cbor:"kdf"`
	AEAD    string `cbor:"aead"`
	Nonce   []byte `cbor:"nonce"`
}

// File is the whole CBOR body: the header plus the ciphertext.
type File struct {
	Header
	CT []byte `cbor:"ct"`
}

var (
	encMode = mustEncMode()
	decMode = mustDecMode()
)

func mustEncMode() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

func mustDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// Generate makes a fresh key pair of the given kind and hpqc scheme name.
// rng nil means crypto/rand.
func Generate(kind, scheme string, rng io.Reader) (*Key, error) {
	if rng == nil {
		rng = rand.Reader
	}
	switch kind {
	case KindNIKE:
		s, err := nikeScheme(scheme)
		if err != nil {
			return nil, err
		}
		priv := s.GeneratePrivateKey(rng)
		return FromPrivate(kind, scheme, priv.Bytes())
	case KindKEM:
		s, err := kemScheme(scheme)
		if err != nil {
			return nil, err
		}
		seed := make([]byte, s.SeedSize())
		if _, err := io.ReadFull(rng, seed); err != nil {
			return nil, err
		}
		return FromPrivate(kind, scheme, seed)
	}
	return nil, fmt.Errorf("%w: unknown kind %q (want %s or %s)", ErrFormat, kind, KindNIKE, KindKEM)
}

// FromPrivate rebuilds a Key from its private material, deriving the public
// key through hpqc. The scheme name is canonicalised.
func FromPrivate(kind, scheme string, private []byte) (*Key, error) {
	switch kind {
	case KindNIKE:
		s, err := nikeScheme(scheme)
		if err != nil {
			return nil, err
		}
		priv, err := s.UnmarshalBinaryPrivateKey(private)
		if err != nil {
			return nil, fmt.Errorf("%w: %s private key: %v", ErrFormat, s.Name(), err)
		}
		return &Key{Kind: kind, Scheme: s.Name(), Public: s.DerivePublicKey(priv).Bytes(), Private: private}, nil
	case KindKEM:
		s, err := kemScheme(scheme)
		if err != nil {
			return nil, err
		}
		if len(private) != s.SeedSize() {
			return nil, fmt.Errorf("%w: %s seed is %d bytes, want %d", ErrFormat, s.Name(), len(private), s.SeedSize())
		}
		pub, _ := s.DeriveKeyPair(private)
		pubBytes, err := pub.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &Key{Kind: kind, Scheme: s.Name(), Public: pubBytes, Private: private}, nil
	}
	return nil, fmt.Errorf("%w: unknown kind %q (want %s or %s)", ErrFormat, kind, KindNIKE, KindKEM)
}

// NIKE returns the hpqc scheme and private key of a KindNIKE key.
func (k *Key) NIKE() (nike.Scheme, nike.PrivateKey, error) {
	if k.Kind != KindNIKE {
		return nil, nil, fmt.Errorf("%w: key kind is %q, not %s", ErrFormat, k.Kind, KindNIKE)
	}
	s, err := nikeScheme(k.Scheme)
	if err != nil {
		return nil, nil, err
	}
	priv, err := s.UnmarshalBinaryPrivateKey(k.Private)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return s, priv, nil
}

// KEM returns the hpqc scheme and private key of a KindKEM key.
func (k *Key) KEM() (kem.Scheme, kem.PrivateKey, error) {
	if k.Kind != KindKEM {
		return nil, nil, fmt.Errorf("%w: key kind is %q, not %s", ErrFormat, k.Kind, KindKEM)
	}
	s, err := kemScheme(k.Scheme)
	if err != nil {
		return nil, nil, err
	}
	if len(k.Private) != s.SeedSize() {
		return nil, nil, fmt.Errorf("%w: seed size", ErrFormat)
	}
	_, priv := s.DeriveKeyPair(k.Private)
	return s, priv, nil
}

// Encrypt wraps the key for the passphrase with a random salt and nonce.
// An empty passphrase is accepted here; the CLI requires --no-passphrase
// for it.
func Encrypt(k *Key, passphrase []byte, kdf KDFParams, rng io.Reader) (*File, error) {
	if rng == nil {
		rng = rand.Reader
	}
	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, err
	}
	return encryptWith(k, passphrase, kdf, salt, nonce)
}

// encryptWith is Encrypt with a caller-chosen salt and nonce; the test
// vectors use it.
func encryptWith(k *Key, passphrase []byte, kdf KDFParams, salt, nonce []byte) (*File, error) {
	kdf, err := kdf.resolve()
	if err != nil {
		return nil, err
	}
	if len(salt) != SaltSize || len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: salt or nonce size", ErrFormat)
	}
	canon, err := FromPrivate(k.Kind, k.Scheme, k.Private)
	if err != nil {
		return nil, err
	}
	f := &File{Header: Header{
		V:       FormatVersion,
		Kind:    canon.Kind,
		Scheme:  canon.Scheme,
		Pub:     canon.Public,
		Comment: k.Comment,
		KDF:     KDF{Name: KDFName, Salt: salt, T: kdf.Time, MKiB: kdf.MemoryKiB, P: kdf.Threads},
		AEAD:    AEADName,
		Nonce:   nonce,
	}}
	aad, err := encMode.Marshal(f.Header)
	if err != nil {
		return nil, err
	}
	key := deriveKey(passphrase, f.KDF)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	f.CT = aead.Seal(nil, nonce, k.Private, aad)
	return f, nil
}

// Decrypt checks the header against the caps, derives the key and opens
// the ciphertext. The returned key's public half is re-derived and checked
// against the header.
func Decrypt(f *File, passphrase []byte) (*Key, error) {
	if f.V != FormatVersion {
		return nil, fmt.Errorf("%w: version %d, want %d", ErrFormat, f.V, FormatVersion)
	}
	if f.KDF.Name != KDFName || f.AEAD != AEADName {
		return nil, fmt.Errorf("%w: kdf %q aead %q; want %s and %s", ErrFormat, f.KDF.Name, f.AEAD, KDFName, AEADName)
	}
	if len(f.KDF.Salt) != SaltSize || len(f.Nonce) != NonceSize {
		return nil, fmt.Errorf("%w: salt or nonce size", ErrFormat)
	}
	params := KDFParams{Time: f.KDF.T, MemoryKiB: f.KDF.MKiB, Threads: f.KDF.P}
	if err := checkKDF(params); err != nil {
		return nil, err
	}
	if f.Kind != KindNIKE && f.Kind != KindKEM {
		return nil, fmt.Errorf("%w: unknown kind %q", ErrFormat, f.Kind)
	}
	aad, err := encMode.Marshal(f.Header)
	if err != nil {
		return nil, err
	}
	key := deriveKey(passphrase, f.KDF)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	private, err := aead.Open(nil, f.Nonce, f.CT, aad)
	if err != nil {
		return nil, ErrPassphrase
	}
	k, err := FromPrivate(f.Kind, f.Scheme, private)
	if err != nil {
		return nil, err
	}
	if string(k.Public) != string(f.Pub) {
		return nil, fmt.Errorf("%w: public key does not match the private key", ErrFormat)
	}
	k.Comment = f.Comment
	return k, nil
}

// Validate reports whether Encrypt accepts p (zero fields meaning the
// defaults), so a caller can refuse bad parameters before prompting for a
// passphrase.
func (p KDFParams) Validate() error {
	_, err := p.resolve()
	return err
}

// resolve fills the zero fields with the defaults and checks the result:
// the one path from caller parameters to the parameters Encrypt writes,
// shared by Validate and Encrypt so the two cannot disagree. Decrypt
// checks a header with checkKDF alone, since a zero there is malformed,
// not a default; checkKDF is the only implementation of the rules.
func (p KDFParams) resolve() (KDFParams, error) {
	p = p.withDefaults()
	return p, checkKDF(p)
}

func checkKDF(p KDFParams) error {
	if p.Time == 0 || p.Time > MaxArgon2Time {
		return fmt.Errorf("%w: argon2id t=%d outside 1..%d", ErrFormat, p.Time, MaxArgon2Time)
	}
	if p.MemoryKiB == 0 || p.MemoryKiB > MaxArgon2MemoryKiB {
		return fmt.Errorf("%w: argon2id m_kib=%d outside 1..%d", ErrFormat, p.MemoryKiB, MaxArgon2MemoryKiB)
	}
	if p.Threads == 0 || p.Threads > MaxArgon2Threads {
		return fmt.Errorf("%w: argon2id p=%d outside 1..%d", ErrFormat, p.Threads, MaxArgon2Threads)
	}
	// RFC 9106 3.1: m must be at least 8*p KiB. golang.org/x/crypto/argon2
	// silently raises a smaller m instead of failing, so such a file
	// would derive a different key than RFC-conforming implementations
	// (the Rust port) or fail to open there; refuse it both ways.
	if uint64(p.MemoryKiB) < 8*uint64(p.Threads) {
		return fmt.Errorf("%w: argon2id m_kib=%d below 8*p=%d KiB (RFC 9106 minimum for p=%d)", ErrFormat, p.MemoryKiB, 8*p.Threads, p.Threads)
	}
	return nil
}

// argon2IDKey is argon2.IDKey; tests replace it to count KDF runs.
var argon2IDKey = argon2.IDKey

func deriveKey(passphrase []byte, k KDF) []byte {
	return argon2IDKey(passphrase, k.Salt, k.T, k.MKiB, uint8(k.P), KeySize)
}

// Encode renders the file as PEM.
func Encode(f *File) ([]byte, error) {
	body, err := encMode.Marshal(f)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: PEMLabel, Bytes: body}), nil
}

// Decode parses PEM with label PEMLabel into a File. Nothing is decrypted.
func Decode(b []byte) (*File, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrFormat)
	}
	if blk.Type != PEMLabel {
		return nil, fmt.Errorf("%w: PEM label %q, want %q", ErrFormat, blk.Type, PEMLabel)
	}
	var f File
	if err := decMode.Unmarshal(blk.Bytes, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &f, nil
}

// Fingerprint is FingerprintPrefix plus the unpadded base64 of
// BLAKE2b-256(scheme || pub), where scheme is the canonical hpqc name.
func Fingerprint(scheme string, pub []byte) string {
	h, err := blake2b.New256(nil)
	if err != nil {
		panic(err)
	}
	h.Write([]byte(scheme))
	h.Write(pub)
	return FingerprintPrefix + base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}

// Fingerprint of the header's public key.
func (h *Header) Fingerprint() string {
	return Fingerprint(h.Scheme, h.Pub)
}

// PublicPEM renders the header's public key in hpqc's PEM format.
func (h *Header) PublicPEM() ([]byte, error) {
	switch h.Kind {
	case KindNIKE:
		s, err := nikeScheme(h.Scheme)
		if err != nil {
			return nil, err
		}
		pub, err := s.UnmarshalBinaryPublicKey(h.Pub)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFormat, err)
		}
		return nikepem.ToPublicPEMBytes(pub, s), nil
	case KindKEM:
		s, err := kemScheme(h.Scheme)
		if err != nil {
			return nil, err
		}
		pub, err := s.UnmarshalBinaryPublicKey(h.Pub)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFormat, err)
		}
		return kempem.ToPublicPEMBytes(pub), nil
	}
	return nil, fmt.Errorf("%w: unknown kind %q", ErrFormat, h.Kind)
}

// PublicKey is a parsed hpqc public key file.
type PublicKey struct {
	Kind   string
	Scheme string
	Public []byte
}

// ErrAmbiguous is a public key PEM whose label names a scheme registered
// both as a NIKE and as a KEM (hpqc's x25519 and x448 KEM adapters share
// the NIKE names), so the file alone cannot say which it is.
var ErrAmbiguous = errors.New("keyfile: scheme is registered as both a NIKE and a KEM")

// ParsePublicPEM reads an hpqc public key PEM ("<SCHEME> PUBLIC KEY") as a
// key of the given kind (KindNIKE or KindKEM), which the caller knows from
// the protocol instance or its own context: the label names only the
// scheme, and some names are registered as both.
func ParsePublicPEM(b []byte, kind string) (*PublicKey, error) {
	name, body, err := publicPEMBlock(b)
	if err != nil {
		return nil, err
	}
	return parsePublic(kind, name, body)
}

// ParsePublicPEMAnyKind returns every reading of a public key PEM, for
// display commands that have no protocol instance: one, or two (NIKE
// first) when the scheme name is registered as both, which callers should
// report as ambiguous (ErrAmbiguous) rather than pick.
func ParsePublicPEMAnyKind(b []byte) ([]*PublicKey, error) {
	name, body, err := publicPEMBlock(b)
	if err != nil {
		return nil, err
	}
	var out []*PublicKey
	for _, kind := range []string{KindNIKE, KindKEM} {
		if pub, err := parsePublic(kind, name, body); err == nil {
			out = append(out, pub)
		} else if !errors.Is(err, errUnknownScheme) {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: unknown scheme %q", ErrFormat, name)
	}
	return out, nil
}

var errUnknownScheme = errors.New("unknown scheme")

func publicPEMBlock(b []byte) (string, []byte, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", nil, fmt.Errorf("%w: no PEM block", ErrFormat)
	}
	const suffix = " PUBLIC KEY"
	if len(blk.Type) <= len(suffix) || blk.Type[len(blk.Type)-len(suffix):] != suffix {
		return "", nil, fmt.Errorf("%w: PEM label %q is not an hpqc public key", ErrFormat, blk.Type)
	}
	return blk.Type[:len(blk.Type)-len(suffix)], blk.Bytes, nil
}

func parsePublic(kind, name string, body []byte) (*PublicKey, error) {
	switch kind {
	case KindNIKE:
		s := nikeschemes.ByName(name)
		if s == nil {
			return nil, fmt.Errorf("%w: %w: %q is not a NIKE", ErrFormat, errUnknownScheme, name)
		}
		pub, err := s.UnmarshalBinaryPublicKey(body)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFormat, err)
		}
		return &PublicKey{Kind: KindNIKE, Scheme: s.Name(), Public: pub.Bytes()}, nil
	case KindKEM:
		s := kemschemes.ByName(name)
		if s == nil {
			return nil, fmt.Errorf("%w: %w: %q is not a KEM", ErrFormat, errUnknownScheme, name)
		}
		pub, err := s.UnmarshalBinaryPublicKey(body)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFormat, err)
		}
		raw, err := pub.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &PublicKey{Kind: KindKEM, Scheme: s.Name(), Public: raw}, nil
	}
	return nil, fmt.Errorf("%w: key kind %q", ErrFormat, kind)
}

func nikeScheme(name string) (nike.Scheme, error) {
	s := nikeschemes.ByName(name)
	if s == nil {
		return nil, fmt.Errorf("%w: unknown NIKE scheme %q", ErrFormat, name)
	}
	return s, nil
}

func kemScheme(name string) (kem.Scheme, error) {
	s := kemschemes.ByName(name)
	if s == nil {
		return nil, fmt.Errorf("%w: unknown KEM scheme %q", ErrFormat, name)
	}
	return s, nil
}
