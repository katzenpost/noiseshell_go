package noise

const (
	// MaxMessageSize is the largest Noise message (handshake message or
	// transport ciphertext) this implementation sends or accepts. It
	// replaces Noise's 65535-byte limit (passed to nyquist as
	// HandshakeConfig.MaxMessageSize) so that every hpqc KEM fits: the
	// largest pqXX message of mceliece8192128-X25519 is about 1.3 MiB.
	// TestAllSchemesFit keeps it above every registered scheme.
	MaxMessageSize = 4 << 20
	// LengthPrefixSize is the u32be length prefix of a handshake message
	// and of an inbandmux record.
	LengthPrefixSize = 4
	// DefaultRecordSize is the ciphertext size the transport record
	// layers aim for when batching (Noise's classic 65535 bytes); it is a
	// latency and buffering target, not a limit: a receiver accepts
	// anything up to MaxMessageSize.
	DefaultRecordSize = 65535
	// DefaultRecordPlaintext is the batch plaintext a record coalescer
	// fills before it sends a record: DefaultRecordSize less the AEAD tag.
	DefaultRecordPlaintext = DefaultRecordSize - aeadOverheadMax
	// KeySize is a Noise cipher key.
	KeySize = 32
	// RekeyNonce is the nonce value Noise's REKEY encrypts under (2^64-1).
	RekeyNonce = ^uint64(0)
	// maxNonce is the last usable nonce; RekeyNonce itself is reserved.
	maxNonce = RekeyNonce - 1

	// StreamLabel is the domain separation string of per-stream key
	// derivation (PLAN D1): key = BLAKE2b-256(key = split key of the wire
	// direction, msg = StreamLabel || u64be(stream id)).
	StreamLabel = "noisesh-stream-v1"
	// ControlStreamID uses the Split keys directly.
	ControlStreamID uint64 = 0
)
