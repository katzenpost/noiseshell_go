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

// TestKDFParamsMatrix: partial parameters are defaulted field by field and
// the result checked against the one rule (caps, m_kib >= 8*p), the same
// way by Validate and Encrypt; a header is checked literally, a zero field
// there being malformed rather than a default. Accepted combinations whose
// Argon2 run would be slow are checked through Validate and the header
// check only.
func TestKDFParamsMatrix(t *testing.T) {
	const (
		dt, dm, dp = DefaultArgon2Time, DefaultArgon2MemoryKiB, DefaultArgon2Threads
		mt, mm, mp = MaxArgon2Time, MaxArgon2MemoryKiB, MaxArgon2Threads
	)
	type P = KDFParams
	for _, tc := range []struct {
		in       P
		resolved P    // what Encrypt writes; zero if refused
		header   bool // whether a header with in's literal values passes
	}{
		{P{}, P{dt, dm, dp}, false},
		{P{0, 1024, 1}, P{dt, 1024, 1}, false},
		{P{1, 0, 1}, P{1, dm, 1}, false},
		{P{1, 1024, 0}, P{1, 1024, dp}, false},
		{P{0, 0, 1}, P{dt, dm, 1}, false},
		{P{0, 1024, 0}, P{dt, 1024, dp}, false},
		{P{1, 0, 0}, P{1, dm, dp}, false},
		// Explicitly small memory with defaulted threads: 8*4 = 32 KiB.
		{P{1, 16, 0}, P{}, false},
		{P{0, 16, 0}, P{}, false},
		{P{1, 31, 0}, P{}, false},
		{P{1, 32, 0}, P{1, 32, dp}, false},
		{P{1, 16, 2}, P{1, 16, 2}, true},
		{P{1, 15, 2}, P{}, false},
		{P{1, 8, 1}, P{1, 8, 1}, true},
		{P{1, 7, 1}, P{}, false},
		// Explicit threads with defaulted memory.
		{P{1, 0, mp}, P{1, dm, mp}, false},
		{P{1, 0, mp + 1}, P{}, false},
		{P{0, 0, mp}, P{dt, dm, mp}, false},
		// Caps.
		{P{mt, mm, mp}, P{mt, mm, mp}, true},
		{P{mt + 1, 1024, 1}, P{}, false},
		{P{1, mm + 1, 1}, P{}, false},
		{P{1, 1024, mp + 1}, P{}, false},
		{P{mt + 1, 0, 0}, P{}, false},
		{P{0, mm + 1, 0}, P{}, false},
		{P{0, 0, mp + 1}, P{}, false},
		{P{0, mm, 0}, P{dt, mm, dp}, false},
		{P{1, 8 * mp, mp}, P{1, 8 * mp, mp}, true},
		{P{1, 8*mp - 1, mp}, P{}, false},
	} {
		ok := tc.resolved != P{}
		cheap := uint64(tc.resolved.Time)*uint64(tc.resolved.MemoryKiB) <= dt*dm
		hdrCheap := uint64(tc.in.Time)*uint64(tc.in.MemoryKiB) <= dt*dm

		if err := tc.in.Validate(); (err == nil) != ok {
			t.Errorf("Validate %+v: err %v, want accepted=%v", tc.in, err, ok)
		} else if err != nil && !errors.Is(err, ErrFormat) {
			t.Errorf("Validate %+v: %v is not ErrFormat", tc.in, err)
		}

		key := genKeyT(t, KindNIKE, "x25519")
		if !ok || cheap {
			f, err := Encrypt(key, []byte("p"), tc.in, nil)
			switch {
			case ok && err != nil:
				t.Errorf("Encrypt %+v: %v", tc.in, err)
			case ok && (P{f.KDF.T, f.KDF.MKiB, f.KDF.P}) != tc.resolved:
				t.Errorf("Encrypt %+v wrote %+v, want %+v", tc.in, f.KDF, tc.resolved)
			case !ok && !errors.Is(err, ErrFormat):
				t.Errorf("Encrypt %+v: want ErrFormat, got %v", tc.in, err)
			}
		}

		if tc.header && !hdrCheap {
			continue
		}
		f, err := Encrypt(key, []byte("p"), fastKDF, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.KDF.T, f.KDF.MKiB, f.KDF.P = tc.in.Time, tc.in.MemoryKiB, tc.in.Threads
		_, err = Decrypt(f, []byte("p"))
		// A header that passes the check derives a key the AEAD (which
		// authenticates the edited header) then refuses.
		if want := map[bool]error{true: ErrPassphrase, false: ErrFormat}[tc.header]; !errors.Is(err, want) {
			t.Errorf("Decrypt header %+v: want %v, got %v", tc.in, want, err)
		}
	}
}
