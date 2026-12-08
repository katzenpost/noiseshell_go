package protocol

// Policy constants for protocol instances. The handshake pattern is fixed by
// kind (PLAN section 3.2, D7); everything else is a name the config chooses.
const (
	// DefaultPQPattern is the Noise pattern used for kind "pqnoise".
	DefaultPQPattern = "pqXX"
	// DefaultClassicalPattern is the Noise pattern used for kind "noise".
	DefaultClassicalPattern = "XX"

	// KindPQNoise selects a KEM-based PQ Noise handshake.
	KindPQNoise = "pqnoise"
	// KindNoise selects a NIKE-based classical Noise handshake.
	KindNoise = "noise"

	// CipherChaChaPoly and CipherAESGCM are the Noise cipher function names.
	CipherChaChaPoly = "ChaChaPoly"
	CipherAESGCM     = "AESGCM"

	// Noise hash function names.
	HashBLAKE2b = "BLAKE2b"
	HashBLAKE2s = "BLAKE2s"
	HashSHA256  = "SHA256"
	HashSHA512  = "SHA512"

	// stringPrefix and stringSeparator build the canonical protocol string
	// in Noise's own convention: Noise_<pattern>_<scheme>_<cipher>_<hash>.
	stringPrefix    = "Noise"
	stringSeparator = "_"
	// stringFields is the number of underscore-separated fields.
	stringFields = 5
)

// Kinds lists the accepted values of the "kind" field.
var Kinds = []string{KindPQNoise, KindNoise}

// Ciphers lists the accepted values of the "cipher" field.
var Ciphers = []string{CipherChaChaPoly, CipherAESGCM}

// Hashes lists the accepted values of the "hash" field.
var Hashes = []string{HashBLAKE2b, HashBLAKE2s, HashSHA256, HashSHA512}
