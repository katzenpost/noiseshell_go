# hpqc scout report

Clone: `/tmp/claude-1001/-home-human/055bdc2d-1039-4b55-9093-c73f7f4cdef5/scratchpad/hpqc-src/hpqc` (shallow clone of `main`, read only, not built). Paths below are relative to that repo root. Everything fetched succeeded; nothing had to fall back to web fetch.

## 1. Repository layout

`go.mod`: `module github.com/katzenpost/hpqc`, `go 1.26.2`. Direct deps worth knowing:

```
codeberg.org/vula/highctidh v1.0.2026101300          # CTIDH (cgo)
filippo.io/mlkem768, filippo.io/mldsa, filippo.io/edwards25519
github.com/fxamacker/cbor/v2 v2.9.1
github.com/katzenpost/circl v1.3.8-0.20260413165442-e2d217fd59f5   # fork of cloudflare/circl
github.com/katzenpost/sphincsplus v0.0.2, github.com/katzenpost/falcon v0.1.0
github.com/katzenpost/sntrup4591761, github.com/katzenpost/chacha20, chacha20poly1305
github.com/shurlinet/go-hqc v0.1.1
github.com/agl/gcmsiv, gitlab.com/elixxir/crypto, gitlab.com/xx_network/crypto
github.com/stretchr/testify v1.8.4
golang.org/x/crypto v0.51.0
```

No `ctidh_cgo` dep; CTIDH comes from `codeberg.org/vula/highctidh`. No upstream `cloudflare/circl`; only the katzenpost fork.

Top-level Go packages: `nike/` (x25519, x448, ctidh/{511,512,1024,2048}, hybrid, diffiehellman [unregistered], pem, schemes), `kem/` (interfaces.go, mlkem768, mlkem, hqc, sntrup, xwing, circlkem, adapter, combiner, pem, schemes), `sign/` (interfaces.go, ed25519, circlsign, mldsa, sphincsplus, falcon, hybrid, pem, schemes), `protocols/{mkem,sealedbox}`, `bacap/`, `voucher/`, `hash/` (BLAKE2b-256 `Sum256`, `Sum256From`), `rand/` (ChaCha20 CSPRNG `rand.Reader`, `NewDeterministicRandReader`), `util/` (`CtIsZero`, `ExplicitBzero`, `util/pem`), `examples/{kem_and_cipher,nike_and_cipher}`, `testvectors/` (shared JSON vectors + `cmd/generate`), `py/` (Python port, PyPI `hpqc`), `rust/` (Rust port), `debian/`, `packaging/`, `misc/`, `docs/`. `docs/layout.md` has an annotated tree matching this.

## 2. Generic interfaces

All three `Scheme` interfaces have `Name() string`. KEM and sign interfaces are copied from circl (BSD header at top of `kem/interfaces.go`, `sign/interfaces.go`).

`kem/interfaces.go`:
```go
type PublicKey interface {
	encoding.BinaryMarshaler
	Scheme() Scheme
	Equal(PublicKey) bool
}
type PrivateKey interface {
	encoding.BinaryMarshaler
	Scheme() Scheme
	Equal(PrivateKey) bool
	Public() PublicKey
}
type Scheme interface {
	Name() string
	GenerateKeyPair() (PublicKey, PrivateKey, error)
	Encapsulate(pk PublicKey) (ct, ss []byte, err error)
	Decapsulate(sk PrivateKey, ct []byte) ([]byte, error)
	UnmarshalBinaryPublicKey([]byte) (PublicKey, error)
	UnmarshalBinaryPrivateKey([]byte) (PrivateKey, error)
	CiphertextSize() int
	SharedKeySize() int
	PrivateKeySize() int
	PublicKeySize() int
	DeriveKeyPair(seed []byte) (PublicKey, PrivateKey)   // panics on wrong seed len
	SeedSize() int
}
```
Errors: `kem.ErrTypeMismatch`, `ErrSeedSize`, `ErrPubKeySize`, `ErrCiphertextSize`, `ErrPrivKeySize`, `ErrPubKey`, `ErrCipherText`.

`nike/nike.go`:
```go
type Key interface {
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler
	encoding.TextMarshaler
	encoding.TextUnmarshaler
	Reset()
	Bytes() []byte
	FromBytes(data []byte) error
}
type PrivateKey interface { Key; Public() PublicKey }
type PublicKey interface  { Key; Blind(blindingFactor PrivateKey) error }
type Scheme interface {
	Name() string
	PublicKeySize() int
	PrivateKeySize() int
	GeneratePrivateKey(rng io.Reader) PrivateKey
	GenerateKeyPair() (PublicKey, PrivateKey, error)
	GenerateKeyPairFromEntropy(rng io.Reader) (PublicKey, PrivateKey, error)
	DeriveSecret(PrivateKey, PublicKey) []byte      // all-zero on degenerate peer key; caller MUST check util.CtIsZero
	DerivePublicKey(PrivateKey) PublicKey
	Blind(groupMember PublicKey, blindingFactor PrivateKey) (blindedGroupMember PublicKey) // nil on degenerate
	NewEmptyPublicKey() PublicKey
	NewEmptyPrivateKey() PrivateKey
	UnmarshalBinaryPublicKey([]byte) (PublicKey, error)
	UnmarshalBinaryPrivateKey([]byte) (PrivateKey, error)
}
```
NIKE keys' `MarshalText` is base64 (std) of `Bytes()`. Note NIKE has no `Equal`, no `SharedKeySize` (secret length == `PublicKeySize()` for all shipped NIKEs) and `DeriveSecret` returns no error.

`sign/interfaces.go`:
```go
type SignatureOpts struct { Context string }
type PublicKey interface {
	encoding.BinaryMarshaler
	crypto.PublicKey
	Scheme() Scheme
	Equal(crypto.PublicKey) bool
}
type PrivateKey interface {
	crypto.PrivateKey
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
	encoding.BinaryMarshaler
	Scheme() Scheme
	Equal(crypto.PrivateKey) bool
}   // deliberately no Public(): some schemes can't derive pk from sk
type Scheme interface {
	Name() string
	GenerateKey() (PublicKey, PrivateKey, error)
	Sign(sk PrivateKey, message []byte, opts *SignatureOpts) []byte     // panics on nil/wrong-type key
	Verify(pk PublicKey, message []byte, signature []byte, opts *SignatureOpts) bool  // false, never panics, on bad key/sig
	DeriveKey(seed []byte) (PublicKey, PrivateKey)
	UnmarshalBinaryPublicKey([]byte) (PublicKey, error)
	UnmarshalBinaryPrivateKey([]byte) (PrivateKey, error)
	PublicKeySize() int
	PrivateKeySize() int
	SignatureSize() int
	SeedSize() int
	SupportsContext() bool
}
```

PEM helpers: `kem/pem`, `sign/pem` expose `ToPublicPEMString/Bytes`, `PublicKeyToFile`, `FromPublicPEMString/Bytes/File(…, scheme)`, and the `Private*` equivalents; `nike/pem` has the same set but every function also takes the `nike.Scheme`. PEM block type is `strings.ToUpper(scheme.Name()) + " PUBLIC KEY"` / `" PRIVATE KEY"` (e.g. `MLKEM768-X25519 PUBLIC KEY`); serialising an all-zero (scrubbed) key panics. `util/pem` is the generic `KeyMaterial` layer underneath. `sign/schemes/marshaltext_test.go` shows sign public keys also implement `encoding.TextMarshaler` yielding PEM text.

## 3. Registries

All three live in `{kem,nike,sign}/schemes/schemes.go` with identical shape: a `potentialSchemes` array (entries may be nil on platforms lacking cgo pieces), an `allSchemes` slice, `init()` lowers names into `allSchemeNames map[string]X.Scheme`, and:

```go
func ByName(name string) kem.Scheme { return allSchemeNames[strings.ToLower(name)] }   // nil if unknown
func All() []kem.Scheme
```
Lookup is **case-insensitive**; `ByName` returns nil (no error) for unknown names. The docstrings on all three `ByName`s say "NIKE scheme" (copy-paste). `docs/schemes.md` is the authoritative name table and matches the source.

**NIKE** (`nike/schemes/schemes.go`; names from each `Name()`): `x25519`, `x448`, `ctidh511`, `ctidh512`, `ctidh1024`, `ctidh2048`, `CTIDH512-X25519`, `CTIDH512-X448`, `CTIDH1024-X25519` (legacy name, wire = X25519‖CTIDH1024), `X25519-CTIDH1024` (same bytes, preferred), `CTIDH1024-X448`, `CTIDH2048-X448`. `CTIDH511-X25519` exists in `nike/hybrid/ctidh.go` but is commented out of the registry (issue #34). `DH4096_RFC3526` (`nike/diffiehellman`) is unregistered (issue #39).

**KEM** (`kem/schemes/schemes.go`): via adapter: `x25519`, `x448`, `ctidh511`, `ctidh512`, `ctidh1024`, `ctidh2048`; PQ: `MLKEM512`, `MLKEM768`, `MLKEM1024`, `sntrup4591761`, `HQC-128`, `HQC-192`, `HQC-256`, `FrodoKEM-640-SHAKE`, `mceliece348864`, `mceliece348864f`, `mceliece460896`, `mceliece460896f`, `mceliece6688128`, `mceliece6688128f`, `mceliece6960119`, `mceliece6960119f`, `mceliece8192128`, `mceliece8192128f`; hybrids: `XWING` (note: upper-case, `kem/xwing/xwing.go`), `Kyber768-X25519`, `MLKEM512-X25519`, `MLKEM768-X25519`, `MLKEM1024-X25519`, `MLKEM1024-X448`, `HQC-128-X25519`, `HQC-192-X25519`, `HQC-256-X25519`, `HQC-256-X448`, `MLKEM768-X25519-HQC` (3 legs), `FrodoKEM-640-SHAKE-X448`, `sntrup4591761-X448`, `mceliece348864-X25519`, `mceliece348864f-X25519`, `mceliece460896-X25519`, `mceliece460896f-X25519`, `mceliece6688128-X25519`, `mceliece6688128f-X25519`, `mceliece6960119-X25519`, `mceliece6960119f-X25519`, `mceliece8192128-X25519`, `mceliece8192128f-X25519`, `MLKEM768-mceliece348864-X25519` (3 legs), `CTIDH512-X25519`, `CTIDH1024-X448` (the last two are combiner-of-adapters, in `potentialSchemes`). Names for circl-backed schemes (`FrodoKEM-640-SHAKE`, `mceliece*`, `Kyber768`) pass through `circlkem.Scheme.Name()` -> `inner.Name()`; confirmed against `docs/schemes.md`. Hybrid leg order matters for wire layout: most put the NIKE adapter first (`MLKEM768-X25519` = x25519 ‖ mlkem768), but `MLKEM768-X25519-HQC` is mlkem768 ‖ x25519 ‖ hqc128 (pub 1184+32+2241, ct 1088+32+4433, pinned in `kem/schemes/kem_test.go`).

**Sign** (`sign/schemes/schemes.go`): `Ed25519`, `Ed448`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `Ed25519-Dilithium2`, `Ed448-Dilithium3`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed25519`; in `potentialSchemes` (nil on Windows for SPHINCS+): `Sphincs+`, `Falcon-padded-512`, `Falcon-padded-1024`, `Ed25519-Sphincs+`, `Ed25519 Sphincs+` (legacy alias with a space), `Ed448-Sphincs+`, `Falcon-padded-512-Ed25519`, `Falcon-padded-1024-Ed25519`. Hybrid signer is `sign/hybrid.New(name, first, second)`, strictly two schemes.

## 4. KEM combiner and NIKE adapter

`kem/combiner/combiner.go` + `split_prf.go`. **N-ary**: `New(name string, schemes []kem.Scheme) (*Scheme, error)` accepts any non-empty slice (errors `ErrEmptySchemes`, `ErrNilScheme`). Public key, private key, seed and ciphertext are plain concatenations of the components in slice order (`PublicKeySize()` etc. are sums; `UnmarshalBinary*` slice by each sub-scheme's size). `SharedKeySize()` is fixed `blake2b.Size256` = 32. Encapsulate runs each sub-KEM, concatenates ciphertexts, and feeds all shared secrets + ciphertexts to the PRF:

```go
// SplitPRF implements the standard-model PRF-then-XOR core function
// of Giacon, Heuer & Poettering (Lemma 8 of "KEM Combiners",
// https://eprint.iacr.org/2018/024.pdf), instantiated with BLAKE2b-256
// in keyed mode as the per-component PRF F:
//
//	key_i  := BLAKE2b-256(unkeyed)(ss_i)
//	hash_i := BLAKE2b-256(
//	             key = key_i,
//	             msg = "splitprf-v1" || u32be(n) ||
//	                   u32be(len(cct_1)) || cct_1 ||
//	                   ...                ||
//	                   u32be(len(cct_n)) || cct_n
//	         )
//	return hash_1 XOR hash_2 XOR ... XOR hash_n
func SplitPRF(ss, cct [][]byte) ([]byte, error)
```
So yes: it is the GHP "split-PRF / PRF-then-XOR" security-preserving combiner (IND-CCA2 if any one leg is), domain-separated with `"splitprf-v1"`, length-prefixed ciphertexts, output 32 bytes, with every intermediate `ExplicitBzero`'d. Vectors in `kem/combiner/testdata/` and `testvectors/kem/mlkem768_x25519_combiner.json`.

`kem/adapter/kem.go` ("hashed ElGamal" NIKE->KEM): `FromNIKE(n nike.Scheme) kem.Scheme` (deployed PRF `BLAKE2bXOF`) and `FromNIKEWithPRF(n, prf PRF)`. `Name()` is the NIKE's name; ct = ephemeral public key; `CiphertextSize() == SharedKeySize() == PublicKeySize()` of the NIKE; `SeedSize()` = 32 (`DeriveKeyPair` seeds the NIKE from a BLAKE2b XOF of `Sum256(seed)`). Encapsulate: `ss = DH(sk_eph, pk_recipient)`, rejected with `ErrLowOrderPoint` if all-zero, then `key = PRF(ss, pk_static, pk_eph)`. Deployed PRF: `blake2b.NewXOF(sharedKeySize, ss)` (or keyed with `Sum256(ss)` if `len(ss)!=32`), write `pkStatic` then `pkEph`, read `len(ss)` bytes. A `SHA256v1` PRF (`"kemadapter-sha256-v1"` label, length-prefixed) exists only for cross-impl vectors. `EncapsulateDeterministically` returns an error (not implemented). There is **no** `kem/hybrid` package; `xwing` is a standalone pre-combined hybrid.

## 5. Hybrid NIKE

`nike/hybrid/hybrid.go`: `type Scheme struct { name string; first, second nike.Scheme }` with unexported fields; instances are package vars in `nike/hybrid/ctidh.go` (no exported constructor; `First()`/`Second()` accessors, `PublicKeyFromKeys`/`PrivateKeyFromKeys`). **Exactly two** components. Keys are `first.Bytes() ‖ second.Bytes()`. Shared secret is **plain concatenation, no hash**:

```go
first := s.first.DeriveSecret(priv.first, pub.first)
second := s.second.DeriveSecret(priv.second, pub.second)
degenerate := util.CtIsZero(first) || util.CtIsZero(second)
secret := make([]byte, len(first)+len(second)); copy(secret, first); copy(secret[len(first):], second)
... if degenerate { util.ExplicitBzero(secret) }
return secret
```
(If either leg is degenerate, the whole secret is zeroed so callers' `CtIsZero` check fires.) `Blind` returns nil if either leg returns nil. Generalising to N would mean replacing `first/second` with `[]nike.Scheme` and `[]nike.PublicKey/PrivateKey`, summing sizes, slicing `FromBytes` by cumulative sizes, concatenating N secrets, and adding an exported `New(name, schemes...)` plus registry entries — structurally the same move the KEM combiner already made. The Python port (`hpqc.nike.hybrid.HybridNIKE`) is also two-NIKE.

## 6. Noise / PQ Noise

hpqc itself contains no Noise code: grep for `nyquist|noise|pqXX|handshake` hits only `docs/related.md`: "nyquist (https://github.com/katzenpost/nyquist): a fork of Yawning Angel's Noise library that uses hpqc's KEMs". Via `gh api`, `github.com/katzenpost/nyquist` (latest tag `v0.0.13`; `go 1.26.2`; requires `github.com/katzenpost/hpqc v0.0.78`) is a fork of Yawning Angel's nyquist `experimental/pqnoise` branch (reference impl for the PQ Noise paper, eprint 2022/539). Layout: `cipherstate.go`, `symmetricstate.go`, `handshakestate.go`, `handshakestate_dh.go`, `handshakestate_kem.go` (token handlers `onWriteTokenE_KEM`, `onReadTokenS_KEM`, `onWriteTokenEkem`, `onReadTokenSkem`, ...), `pattern/` (`interactive.go`, `oneway.go`, `deferred.go`, `psk.go`, `pq_interactive.go`, `pq_oneway.go`, `validity.go`), `kem/`, `dh/`, `cipher/`, `hash/`, `seec/`. PQ pattern names: `pqNN pqNK pqNX pqXN pqXK pqXX pqKN pqKK pqKX pqIN pqIK pqIX` and one-way `pqN`. Integration with hpqc: `nyquist/kem/kem.go` imports `github.com/katzenpost/hpqc/kem` and wraps `kem.Scheme` directly (`GenerateKeypair(scheme kem.Scheme, genRand)` -> `scheme.DeriveKeyPair(seed)`, `Enc` -> `pubTo.Scheme().Encapsulate`, `Dec` -> `Decapsulate`, length-checked against `CiphertextSize()`); `nyquist/dh/nike.go` imports `github.com/katzenpost/hpqc/nike` to adapt any `nike.Scheme` as a Noise DH function. So any hpqc KEM name from section 3 (e.g. `MLKEM768-X25519`) plugs into a `pqXX` handshake. The katzenpost monorepo depends on `github.com/katzenpost/nyquist v0.0.13` and `hpqc v0.0.96`.

## 7. CBOR

hpqc does use `github.com/fxamacker/cbor/v2 v2.9.1`, in `voucher/messages.go`, `voucher/voucher.go`, and `protocols/mkem/ciphertext.go`. Pattern (voucher/messages.go): a package-level `ccbor cbor.EncMode` built from `cbor.CanonicalEncOptions().EncMode()`, `ccbor.Marshal(p)` for encoding, plain `cbor.Unmarshal(data, p)` for decoding. The katzenpost monorepo's `go.mod` (`module github.com/katzenpost/katzenpost`, `go 1.26.11`) uses the same `github.com/fxamacker/cbor/v2 v2.9.1`.

## 8. Tests and CI

70 `_test.go` files, 57 of them using `github.com/stretchr/testify/require`; remainder use bare `testing`. Conventions: table/`t.Run(scheme.Name(), ...)` loops over `schemes.All()`; JSON vector files in per-package `testdata/` (`os.ReadFile("testdata/...json")` + `json.Unmarshal`) and in top-level `testvectors/` shared with Python and Rust (`testvectors/README.md` describes the hierarchy and `testvectors/cmd/generate` regenerates them); `*_benchmark_test.go` benchmarks; "harden_consistency" tests per interface asserting wrong-type keys return nil/false/error rather than panicking; Wycheproof vectors under `testvectors/wycheproof/`. `Makefile` only includes `packaging/debian/targets.mk` (deb targets: `make deb DISTRO=debian-13`, `deb-test`, `deb-ci`). CI in `.github/workflows/`: `go.yml` (`go test -v ./...`, Go from `go-version-file: go.mod`), `macos-golang-test.yml` (`HIGHCTIDH_PORTABLE=1`, `CGO_ENABLED=1`, custom `CGO_LDFLAGS` stack size), `windows-msys-64bit-gcc-ucrt-msvcrt-golang-test.yml`, `ubuntu-golang-cross-compile-test.yml`, `python.yml`, `rust.yml`, `deb.yml`, `publish-py.yml`. **No linter config** (no `.golangci*`, no vet/staticcheck/gofmt step found). `docs/` exists: `bacap.md building.md constructions.md ctidh.md go.md layout.md related.md schemes.md`. Also `BREAKING_CHANGES.md`, `PLANNED_CHANGES.md`, `testvectors/README.md`, `py/README.md`, `rust/README.md`. License: `AGPL-3.0-only` (file `LICENSE`), with SPDX headers on newer files; `kem/interfaces.go`/`sign/interfaces.go` carry circl's BSD text; `nike/diffiehellman` keeps a BSD-2 license.

## 9. README guidelines (katzenpost/website PR 261 and its source PR 260)

PR 261 ("README: follow the README checklist", open, by david415) rewrites the website README against the checklist added in **PR 260** ("docs: add Writing READMEs checklist", merged, reviewed by jdormansteele), file `content/en/docs/misc/writing_readmes.md`, published at `/docs/writing_readmes/`. The rules, quoted:

```
A README is the doorway into a repository for one named audience: a
user who wants a client running, an operator, an application
developer, or a contributor. Write it for that reader. Use this
checklist for every Katzenpost repository.

## Checklist

1. **Who is this for?** Name the primary audience, and at most one
   secondary audience, before writing.
2. **One sentence.** Say what this repository is and what it is for,
   in that audience's words.
3. **Is it for you?** Say what it does and does not do, and when to
   use something else.
4. **Fastest path to success.** Installation, then the smallest
   working example, with commands that actually run.
5. **Map.** List what is in the repository (crates, modules,
   binaries), with one line and a link each.
6. **Link out, don't dump.** Specifications, design notes and long
   how-tos live in `docs/` or on this website; the README stays short.
7. **Status and compatibility.** Versions, wire versions, what it
   interoperates with, and which test vectors prove it.
8. **Testing, contributing, licence.** Briefly.
9. **Checked.** Every command and claim is verified against the code;
   the README describes only this repository; no bragging.
   Changelog-style "new in" sections belong in a changelog or the
   release notes.

## Where the rest goes

[Diátaxis] divides documentation into four kinds: tutorials ... how-to
guides ... reference ... and explanation ... A README is none of these at
length. It gives the reader one quick start and then links to each kind
where it lives, in the repository's `docs/` or on this website.
```
Sources cited: Diátaxis, Readme Driven Development, Art of README (archived), Standard Readme, Google developer doc style guide, Write the Docs, *Docs for Developers*.

Nothing in the checklist mandates badges, a "Warning" section, or a length limit beyond "stays short"; the "Status" item (versions, wire versions, interop, which test vectors prove it) is the closest to a status/warning section. PR 261's description shows the intended application: audience paragraph first; one-sentence "what this is" with one org link; an "is it for you" line pointing elsewhere; "Local preview" with verified commands plus the CI container command; a `## Map` bullet list of directories; link to sub-READMEs instead of repeating them; pinned tool version as Status; `## Contributing` ("Open a pull request against `main`; the render check must pass") and a licence note; and dropping a claim (Netlify deploy) the author could not verify. hpqc's own `README.md` already follows this shape and is a good template: title + badges (pkg.go.dev, PyPI, Go tests, Python tests), one-paragraph description with audience + "no external security review ... experimental" + "if you need reviewed ML-KEM alone, Go's crypto/mlkem or CIRCL is the better choice", a small mermaid diagram, `## Quick start` (Go/Python/Rust snippets), `## Docs` (links into `docs/`), `## Status` (module tag 0.0.96, API-break policy, interop via `testvectors/`), `## Testing and contributing`, `## License`.
