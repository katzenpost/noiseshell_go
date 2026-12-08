package keyfile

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
	// nonce lengths in bytes.
	SaltSize  = 16
	NonceSize = 24
)
