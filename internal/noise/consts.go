package noise

const (
	// MaxMessageSize is the Noise maximum message size; the record layers
	// (handshake messages and inbandmux records) carry a u16be length, so
	// nothing larger can go on the wire.
	MaxMessageSize = 65535
	// LengthPrefixSize is the u16be length prefix of a handshake message
	// and of an inbandmux record.
	LengthPrefixSize = 2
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
