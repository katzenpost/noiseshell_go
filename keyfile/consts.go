package keyfile

import "os"

const (
	// PEMLabel is the PEM block type of a noisesh private key.
	PEMLabel = "NOISESH PRIVATE KEY"
	// FormatVersion is the "v" field of the CBOR body.
	FormatVersion = 1

	// KindNIKE and KindKEM are the "kind" field values.
	KindNIKE = "nike"
	KindKEM  = "kem"

	// KDFName and AEADName are the algorithm labels stored in the header.
	KDFName  = "argon2id"
	AEADName = "xchacha20poly1305"

	// Argon2id defaults: RFC 9106 second recommended parameter set.
	DefaultArgon2Time      = 3
	DefaultArgon2MemoryKiB = 64 * 1024
	DefaultArgon2Threads   = 4

	// Caps enforced on decrypt so a hostile header cannot exhaust the
	// machine. The plan leaves the numbers open; these are 16 times the
	// defaults.
	MaxArgon2Time      = 48
	MaxArgon2MemoryKiB = 1024 * 1024
	MaxArgon2Threads   = 64

	// SaltSize and NonceSize are the Argon2id salt and XChaCha20-Poly1305
	// nonce lengths in bytes; KeySize is the AEAD key the KDF produces.
	SaltSize  = 16
	NonceSize = 24
	KeySize   = 32

	// FingerprintPrefix labels a fingerprint: BLAKE2b-256 over the
	// canonical scheme name followed by the public key bytes, encoded as
	// unpadded standard base64 (OpenSSH's "SHA256:" convention).
	FingerprintPrefix = "BLAKE2b:"

	// PrivateFileMode and PublicFileMode are the permissions Save uses.
	PrivateFileMode os.FileMode = 0o600
	PublicFileMode  os.FileMode = 0o644
	// DirMode is used for parent directories Save creates.
	DirMode os.FileMode = 0o700

	// PublicSuffix is appended to a private key path for its public key
	// file, as OpenSSH does.
	PublicSuffix = ".pub"

	// maxPEMSize bounds a key file read from disk. A key file holds the
	// public key in its header; the largest (mceliece8192128-X25519,
	// 1357856 bytes) is about 1.8 MB in base64.
	maxPEMSize = 8 << 20
)
