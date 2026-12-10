package keyfile

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"golang.org/x/crypto/chacha20poly1305"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// fastKDF keeps the unit tests quick; the defaults are exercised once in
// TestDefaultsPersisted.
var fastKDF = KDFParams{Time: 1, MemoryKiB: 1024, Threads: 1}

func TestRoundTrip(t *testing.T) {
	for _, c := range []struct{ kind, scheme string }{
		{KindNIKE, "x25519"},
		{KindKEM, "MLKEM768-X25519"},
	} {
		t.Run(c.scheme, func(t *testing.T) {
			key, err := Generate(c.kind, c.scheme, nil)
			if err != nil {
				t.Fatal(err)
			}
			key.Comment = "test@host"
			pass := []byte("correct horse")
			f, err := Encrypt(key, pass, fastKDF, nil)
			if err != nil {
				t.Fatal(err)
			}
			pemBytes, err := Encode(f)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(pemBytes, []byte("-----BEGIN "+PEMLabel+"-----")) {
				t.Fatalf("missing PEM label in %s", pemBytes)
			}
			f2, err := Decode(pemBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decrypt(f2, pass)
			if err != nil {
				t.Fatal(err)
			}
			if got.Kind != key.Kind || got.Scheme != key.Scheme || got.Comment != key.Comment ||
				!bytes.Equal(got.Public, key.Public) || !bytes.Equal(got.Private, key.Private) {
				t.Fatalf("round trip mismatch: %+v vs %+v", got, key)
			}
			if _, err := Decrypt(f2, []byte("wrong")); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: want ErrPassphrase, got %v", err)
			}
			// Tampering with a cleartext field must fail via the AEAD.
			f3 := *f2
			f3.Comment = "evil@host"
			if _, err := Decrypt(&f3, pass); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("tampered header: want ErrPassphrase, got %v", err)
			}
			f4 := *f2
			f4.Pub = append([]byte{}, f2.Pub...)
			f4.Pub[0] ^= 1
			if _, err := Decrypt(&f4, pass); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("tampered pub: want ErrPassphrase, got %v", err)
			}
			// The public key must rebuild as an hpqc key and read back
			// from hpqc's PEM format.
			pub, err := f2.PublicPEM()
			if err != nil {
				t.Fatal(err)
			}
			label := strings.ToUpper(c.scheme) + " PUBLIC KEY"
			if !bytes.Contains(pub, []byte(label)) {
				t.Fatalf("public PEM lacks %q: %s", label, pub)
			}
			pubBytes, err := ParsePublicPEM(pub, c.kind)
			if err != nil {
				t.Fatal(err)
			}
			if pubBytes.Kind != c.kind || !bytes.Equal(pubBytes.Public, key.Public) {
				t.Fatalf("public PEM round trip: %+v", pubBytes)
			}
			// Empty passphrase is permitted at this layer (the CLI gates it).
			fe, err := Encrypt(key, nil, fastKDF, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decrypt(fe, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGenerateRejects(t *testing.T) {
	if _, err := Generate(KindKEM, "x25519-no-such", nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("unknown scheme: %v", err)
	}
	if _, err := Generate("rsa", "x25519", nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("unknown kind: %v", err)
	}
}

func TestParamsPersistedAndCapped(t *testing.T) {
	key, err := Generate(KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := KDFParams{Time: 2, MemoryKiB: 2048, Threads: 2}
	f, err := Encrypt(key, []byte("p"), p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.KDF.Name != KDFName || f.KDF.T != 2 || f.KDF.MKiB != 2048 || f.KDF.P != 2 || len(f.KDF.Salt) != SaltSize {
		t.Fatalf("kdf header %+v", f.KDF)
	}
	if f.AEAD != AEADName || len(f.Nonce) != NonceSize || f.V != FormatVersion {
		t.Fatalf("header %+v", f.Header)
	}
	// A header asking for more than the caps is refused before any KDF work.
	for _, mutate := range []func(*File){
		func(f *File) { f.KDF.T = MaxArgon2Time + 1 },
		func(f *File) { f.KDF.MKiB = MaxArgon2MemoryKiB + 1 },
		func(f *File) { f.KDF.P = MaxArgon2Threads + 1 },
		func(f *File) { f.KDF.T = 0 },
		func(f *File) { f.KDF.Name = "scrypt" },
		func(f *File) { f.AEAD = "aesgcm" },
		func(f *File) { f.V = FormatVersion + 1 },
		func(f *File) { f.Nonce = f.Nonce[:NonceSize-1] },
	} {
		g := *f
		mutate(&g)
		if _, err := Decrypt(&g, []byte("p")); !errors.Is(err, ErrFormat) {
			t.Fatalf("%+v: want ErrFormat, got %v", g.Header, err)
		}
	}
	// Zero params mean the defaults.
	f2, err := Encrypt(key, []byte("p"), KDFParams{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f2.KDF.T != DefaultArgon2Time || f2.KDF.MKiB != DefaultArgon2MemoryKiB || f2.KDF.P != DefaultArgon2Threads {
		t.Fatalf("defaults not applied: %+v", f2.KDF)
	}
	if _, err := Decrypt(f2, []byte("p")); err != nil {
		t.Fatal(err)
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	key, err := Generate(KindKEM, "MLKEM768-X25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Encrypt(key, []byte("x"), fastKDF, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sub", "id")
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != PrivateFileMode {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	if err := Save(path, f); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite must fail with ErrExist, got %v", err)
	}
	g, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.CT, f.CT) || g.Scheme != f.Scheme {
		t.Fatal("load mismatch")
	}
}

func TestFingerprint(t *testing.T) {
	fp := Fingerprint("x25519", make([]byte, 32))
	if !strings.HasPrefix(fp, FingerprintPrefix) || strings.Contains(fp, "=") {
		t.Fatalf("fingerprint %q", fp)
	}
	if Fingerprint("x448", make([]byte, 32)) == fp {
		t.Fatal("scheme name must be part of the fingerprint input")
	}
}

// vector is one entry of testdata/vectors.json. Every field but pem is an
// input; pem is the expected file. Implementations in other languages
// derive the key pair from private (hpqc DeriveKeyPair for KEM, the raw
// private key for NIKE), encrypt with the fixed salt and nonce, and must
// produce pem byte for byte; and must decrypt pem with the passphrase.
type vector struct {
	Kind        string    `json:"kind"`
	Scheme      string    `json:"scheme"`
	Private     string    `json:"private_hex"`
	Comment     string    `json:"comment"`
	Passphrase  string    `json:"passphrase"`
	KDF         KDFParams `json:"kdf"`
	Salt        string    `json:"salt_hex"`
	Nonce       string    `json:"nonce_hex"`
	Fingerprint string    `json:"fingerprint"`
	PEM         string    `json:"pem"`
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	var vecs []vector
	if *update {
		vecs = []vector{
			{Kind: KindNIKE, Scheme: "x25519", Private: strings.Repeat("01", 32), Comment: "vector nike",
				Passphrase: "noisesh", KDF: KDFParams{Time: 1, MemoryKiB: 1024, Threads: 1},
				Salt: strings.Repeat("a5", SaltSize), Nonce: strings.Repeat("5a", NonceSize)},
			{Kind: KindKEM, Scheme: "MLKEM768-X25519", Private: strings.Repeat("02", kemschemes.ByName("MLKEM768-X25519").SeedSize()),
				Comment: "vector kem", Passphrase: "noisesh", KDF: DefaultKDF(),
				Salt: strings.Repeat("b6", SaltSize), Nonce: strings.Repeat("6b", NonceSize)},
		}
	} else {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &vecs); err != nil {
			t.Fatal(err)
		}
	}
	for i := range vecs {
		v := &vecs[i]
		t.Run(v.Scheme, func(t *testing.T) {
			priv, _ := hex.DecodeString(v.Private)
			salt, _ := hex.DecodeString(v.Salt)
			nonce, _ := hex.DecodeString(v.Nonce)
			key, err := FromPrivate(v.Kind, v.Scheme, priv)
			if err != nil {
				t.Fatal(err)
			}
			key.Comment = v.Comment
			f, err := encryptWith(key, []byte(v.Passphrase), v.KDF, salt, nonce)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Encode(f)
			if err != nil {
				t.Fatal(err)
			}
			fp := Fingerprint(key.Scheme, key.Public)
			if *update {
				v.PEM, v.Fingerprint = string(got), fp
				return
			}
			if string(got) != v.PEM {
				t.Fatalf("vector mismatch:\n%s\nwant\n%s", got, v.PEM)
			}
			if fp != v.Fingerprint {
				t.Fatalf("fingerprint %q want %q", fp, v.Fingerprint)
			}
			f2, err := Decode([]byte(v.PEM))
			if err != nil {
				t.Fatal(err)
			}
			dec, err := Decrypt(f2, []byte(v.Passphrase))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dec.Private, priv) || !bytes.Equal(dec.Public, key.Public) {
				t.Fatal("decrypted vector differs")
			}
		})
	}
	if *update {
		b, err := json.MarshalIndent(vecs, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHPQCKeysRebuild(t *testing.T) {
	k, err := Generate(KindKEM, "MLKEM768-X25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, priv, err := k.KEM()
	if err != nil {
		t.Fatal(err)
	}
	if s != kemschemes.ByName("MLKEM768-X25519") {
		t.Fatal("scheme")
	}
	pub, _ := priv.Public().MarshalBinary()
	if !bytes.Equal(pub, k.Public) {
		t.Fatal("kem public mismatch")
	}
	n, err := Generate(KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	ns, npriv, err := n.NIKE()
	if err != nil {
		t.Fatal(err)
	}
	if ns != nikeschemes.ByName("x25519") || !bytes.Equal(ns.DerivePublicKey(npriv).Bytes(), n.Public) {
		t.Fatal("nike public mismatch")
	}
}

// TestSaveLoadLargestKEM checks a Classic McEliece key file (the largest
// public key of any registered scheme) loads.
func TestSaveLoadLargestKEM(t *testing.T) {
	key, err := Generate(KindKEM, "mceliece8192128-X25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Encrypt(key, []byte("x"), fastKDF, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	pubPath, err := SavePublic(path, &f.Header)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(g, []byte("x")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicPEM(b, KindKEM); err != nil {
		t.Fatal(err)
	}
}

// TestPublicPEMKind: x25519 is registered as a NIKE and as a KEM (hpqc's
// adapter) under one name, so the caller's kind decides and the any-kind
// reader reports both readings.
func TestPublicPEMKind(t *testing.T) {
	for _, kind := range []string{KindNIKE, KindKEM} {
		k := genKeyT(t, kind, "x25519")
		f, err := Encrypt(k, []byte("x"), fastKDF, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.PublicPEM()
		if err != nil {
			t.Fatal(err)
		}
		for _, as := range []string{KindNIKE, KindKEM} {
			pub, err := ParsePublicPEM(b, as)
			if err != nil || pub.Kind != as || !bytes.Equal(pub.Public, k.Public) {
				t.Fatalf("%s key read as %s: %+v %v", kind, as, pub, err)
			}
		}
		all, err := ParsePublicPEMAnyKind(b)
		if err != nil || len(all) != 2 || all[0].Kind != KindNIKE || all[1].Kind != KindKEM {
			t.Fatalf("any kind: %+v %v", all, err)
		}
	}
	// A scheme that is only a KEM has one reading, and is not a NIKE.
	k := genKeyT(t, KindKEM, "MLKEM768-X25519")
	f, _ := Encrypt(k, []byte("x"), fastKDF, nil)
	b, _ := f.PublicPEM()
	if all, err := ParsePublicPEMAnyKind(b); err != nil || len(all) != 1 || all[0].Kind != KindKEM {
		t.Fatalf("MLKEM any kind: %+v %v", all, err)
	}
	if _, err := ParsePublicPEM(b, KindNIKE); !errors.Is(err, ErrFormat) {
		t.Fatalf("MLKEM as NIKE: %v", err)
	}
	if _, err := ParsePublicPEM(b, "bogus"); !errors.Is(err, ErrFormat) {
		t.Fatalf("bogus kind: %v", err)
	}
}

func genKeyT(t *testing.T, kind, scheme string) *Key {
	t.Helper()
	k, err := Generate(kind, scheme, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestKDFMemoryBelowEightP: RFC 9106 (and the Rust argon2 crate) require
// m_kib >= 8*p; golang.org/x/crypto/argon2 silently raises a smaller m, so
// a file written with one would not open elsewhere. Both directions refuse.
func TestKDFMemoryBelowEightP(t *testing.T) {
	key, err := Generate(KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []KDFParams{
		{Time: 1, MemoryKiB: 15, Threads: 2},
		{Time: 1, MemoryKiB: 7, Threads: 1},
		{Time: 1, MemoryKiB: 31, Threads: 4},
	} {
		_, err := Encrypt(key, []byte("p"), p, nil)
		if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "8*p") {
			t.Fatalf("encrypt %+v: want an m_kib < 8*p error, got %v", p, err)
		}
		if err := p.Validate(); err == nil {
			t.Fatalf("Validate %+v: accepted", p)
		}
	}
	// The minimum itself is fine.
	ok := KDFParams{Time: 1, MemoryKiB: 16, Threads: 2}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err := Encrypt(key, []byte("p"), ok, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(f, []byte("p")); err != nil {
		t.Fatal(err)
	}
	// A header below the minimum is refused before any KDF work, as a
	// format error rather than a wrong passphrase.
	g := *f
	g.KDF.MKiB = 15
	if _, err := Decrypt(&g, []byte("p")); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "8*p") {
		t.Fatalf("decrypt m_kib=15 p=2: want an m_kib < 8*p error, got %v", err)
	}
}

// TestKDFParamsResolve: caller parameters have each zero field replaced by
// its default, then the result must be within the caps and have
// m_kib >= 8*p. Validate reports the same verdict as resolve (which is
// what Encrypt uses).
func TestKDFParamsResolve(t *testing.T) {
	const (
		dt, dm, dp = DefaultArgon2Time, DefaultArgon2MemoryKiB, DefaultArgon2Threads
		mt, mm, mp = MaxArgon2Time, MaxArgon2MemoryKiB, MaxArgon2Threads
	)
	tests := []struct {
		name    string
		in      KDFParams
		want    KDFParams // the resolved parameters when accepted
		wantErr string    // substring of the error when rejected
	}{
		{"all defaults", KDFParams{}, KDFParams{dt, dm, dp}, ""},
		{"default t", KDFParams{0, 1024, 1}, KDFParams{dt, 1024, 1}, ""},
		{"default m", KDFParams{1, 0, 1}, KDFParams{1, dm, 1}, ""},
		{"default p", KDFParams{1, 1024, 0}, KDFParams{1, 1024, dp}, ""},
		{"default t and m", KDFParams{0, 0, 1}, KDFParams{dt, dm, 1}, ""},
		{"default t and p", KDFParams{0, 1024, 0}, KDFParams{dt, 1024, dp}, ""},
		{"default m and p", KDFParams{1, 0, 0}, KDFParams{1, dm, dp}, ""},
		{"max p, default m", KDFParams{1, 0, mp}, KDFParams{1, dm, mp}, ""},
		{"max p, default t and m", KDFParams{0, 0, mp}, KDFParams{dt, dm, mp}, ""},
		{"max m, default t and p", KDFParams{0, mm, 0}, KDFParams{dt, mm, dp}, ""},
		{"all at caps", KDFParams{mt, mm, mp}, KDFParams{mt, mm, mp}, ""},
		{"m = 8*p, p=1", KDFParams{1, 8, 1}, KDFParams{1, 8, 1}, ""},
		{"m = 8*p, p=2", KDFParams{1, 16, 2}, KDFParams{1, 16, 2}, ""},
		{"m = 8*p, default p", KDFParams{1, 8 * dp, 0}, KDFParams{1, 8 * dp, dp}, ""},
		{"m = 8*p, max p", KDFParams{1, 8 * mp, mp}, KDFParams{1, 8 * mp, mp}, ""},

		{"m < 8*p, p=1", KDFParams{1, 7, 1}, KDFParams{}, "8*p"},
		{"m < 8*p, p=2", KDFParams{1, 15, 2}, KDFParams{}, "8*p"},
		{"m < 8*p, default p", KDFParams{1, 8*dp - 1, 0}, KDFParams{}, "8*p"},
		{"m < 8*p, default t and p", KDFParams{0, 16, 0}, KDFParams{}, "8*p"},
		{"m < 8*p, max p", KDFParams{1, 8*mp - 1, mp}, KDFParams{}, "8*p"},
		{"t over cap", KDFParams{mt + 1, 1024, 1}, KDFParams{}, "t="},
		{"m over cap", KDFParams{1, mm + 1, 1}, KDFParams{}, "m_kib="},
		{"p over cap", KDFParams{1, 1024, mp + 1}, KDFParams{}, "p="},
		{"t over cap, rest default", KDFParams{mt + 1, 0, 0}, KDFParams{}, "t="},
		{"m over cap, rest default", KDFParams{0, mm + 1, 0}, KDFParams{}, "m_kib="},
		{"p over cap, rest default", KDFParams{0, 0, mp + 1}, KDFParams{}, "p="},
		{"p over cap, default m", KDFParams{1, 0, mp + 1}, KDFParams{}, "p="},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.in.resolve()
			verr := tc.in.Validate()
			if (err == nil) != (verr == nil) {
				t.Fatalf("resolve err %v, Validate err %v: must agree", err, verr)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("resolve(%+v): %v", tc.in, err)
				}
				if got != tc.want {
					t.Fatalf("resolve(%+v) = %+v, want %+v", tc.in, got, tc.want)
				}
				return
			}
			if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("resolve(%+v): want ErrFormat containing %q, got %v", tc.in, tc.wantErr, err)
			}
		})
	}
}

// countKDFRuns replaces the Argon2 function for the rest of the test and
// returns a pointer to the number of times it has been called.
func countKDFRuns(t *testing.T) *int {
	t.Helper()
	n := new(int)
	orig := argon2IDKey
	argon2IDKey = func(pass, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		*n++
		return orig(pass, salt, time, memory, threads, keyLen)
	}
	t.Cleanup(func() { argon2IDKey = orig })
	return n
}

// withHeaderKDF returns a copy of f (encrypting plaintext) whose header
// carries the literal KDF parameters p, with the ciphertext re-sealed under
// aeadKey and the AAD of the edited header. The result is authentic: only
// the KDF field differs from what Encrypt would write.
func withHeaderKDF(t *testing.T, f *File, plaintext []byte, p KDFParams, aeadKey []byte) *File {
	t.Helper()
	g := *f
	g.KDF.T, g.KDF.MKiB, g.KDF.P = p.Time, p.MemoryKiB, p.Threads
	aad, err := encMode.Marshal(g.Header)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(aeadKey)
	if err != nil {
		t.Fatal(err)
	}
	g.CT = aead.Seal(nil, g.Nonce, plaintext, aad)
	return &g
}

// TestDecryptRejectsBadKDFHeader: a header's KDF parameters are checked
// literally (a zero is malformed, not a default) and an invalid one is
// refused as ErrFormat before Argon2 runs. Each file is otherwise well
// formed and authenticated under its own header. No passphrase can derive
// the key for invalid parameters, so the file is sealed under the key
// fastKDF derives; Decrypt must never get as far as trying it.
func TestDecryptRejectsBadKDFHeader(t *testing.T) {
	const mt, mm, mp = MaxArgon2Time, MaxArgon2MemoryKiB, MaxArgon2Threads
	tests := []struct {
		name    string
		kdf     KDFParams
		wantErr string
	}{
		{"zero t", KDFParams{0, 1024, 1}, "t="},
		{"zero m", KDFParams{1, 0, 1}, "m_kib="},
		{"zero p", KDFParams{1, 1024, 0}, "p="},
		{"all zero", KDFParams{0, 0, 0}, "t="},
		{"t over cap", KDFParams{mt + 1, 1024, 1}, "t="},
		{"m over cap", KDFParams{1, mm + 1, 1}, "m_kib="},
		{"p over cap", KDFParams{1, 1024, mp + 1}, "p="},
		{"m < 8*p, p=1", KDFParams{1, 7, 1}, "8*p"},
		{"m < 8*p, p=2", KDFParams{1, 15, 2}, "8*p"},
		{"m < 8*p, max p", KDFParams{1, 8*mp - 1, mp}, "8*p"},
	}
	pass := []byte("p")
	key := genKeyT(t, KindNIKE, "x25519")
	f, err := Encrypt(key, pass, fastKDF, nil)
	if err != nil {
		t.Fatal(err)
	}
	aeadKey := deriveKey(pass, f.KDF)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := withHeaderKDF(t, f, key.Private, tc.kdf, aeadKey)
			runs := countKDFRuns(t)
			_, err := Decrypt(g, pass)
			if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want ErrFormat containing %q, got %v", tc.wantErr, err)
			}
			if *runs != 0 {
				t.Fatalf("Argon2 ran %d times; the header must be refused first", *runs)
			}
		})
	}
}

// TestDecryptAcceptsValidKDFHeader: a file whose header has valid KDF
// parameters (small ones, including m_kib exactly 8*p) decrypts with the
// right passphrase, and with a wrong one fails as ErrPassphrase, not as a
// format error.
func TestDecryptAcceptsValidKDFHeader(t *testing.T) {
	tests := []struct {
		name string
		kdf  KDFParams
	}{
		{"minimum", KDFParams{1, 8, 1}},
		{"m = 8*p, p=2", KDFParams{1, 16, 2}},
		{"m = 8*p, p=4", KDFParams{1, 32, 4}},
		{"t=2", KDFParams{2, 64, 1}},
		{"fastKDF", fastKDF},
	}
	pass := []byte("right")
	key := genKeyT(t, KindNIKE, "x25519")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Encrypt(key, pass, tc.kdf, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := (KDFParams{f.KDF.T, f.KDF.MKiB, f.KDF.P}); got != tc.kdf {
				t.Fatalf("header has %+v, want %+v", got, tc.kdf)
			}
			runs := countKDFRuns(t)
			dec, err := Decrypt(f, pass)
			if err != nil {
				t.Fatalf("right passphrase: %v", err)
			}
			if *runs != 1 {
				t.Fatalf("Argon2 ran %d times, want 1", *runs)
			}
			if !bytes.Equal(dec.Private, key.Private) {
				t.Fatal("decrypted key differs")
			}
			if _, err := Decrypt(f, []byte("wrong")); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: want ErrPassphrase, got %v", err)
			}
		})
	}
}

// TestDecryptHeaderIsAuthenticated: the whole cleartext header is the
// AEAD associated data, so changing the KDF parameters to other valid
// values without re-sealing fails authentication (ErrPassphrase) with the
// right passphrase.
func TestDecryptHeaderIsAuthenticated(t *testing.T) {
	pass := []byte("p")
	key := genKeyT(t, KindNIKE, "x25519")
	f, err := Encrypt(key, pass, KDFParams{1, 16, 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []KDFParams{{2, 16, 2}, {1, 32, 2}, {1, 16, 1}} {
		g := *f
		g.KDF.T, g.KDF.MKiB, g.KDF.P = p.Time, p.MemoryKiB, p.Threads
		if _, err := Decrypt(&g, pass); !errors.Is(err, ErrPassphrase) {
			t.Errorf("header kdf %+v, not re-sealed: want ErrPassphrase, got %v", p, err)
		}
		// The same edit re-sealed under the edited header (and the key
		// its parameters derive) opens: what fails above is the AAD.
		resealed := withHeaderKDF(t, f, key.Private, p, deriveKey(pass, g.KDF))
		if _, err := Decrypt(resealed, pass); err != nil {
			t.Errorf("header kdf %+v, re-sealed: %v", p, err)
		}
	}
}
