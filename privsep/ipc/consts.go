package ipc

const (
	// HeaderSize is the u32be length plus the type byte.
	HeaderSize = 5
	// MaxMessage is the hard bound on the type byte plus body of one
	// message, both ways. The largest legitimate message is a KEM
	// ciphertext or a session hand-off (a few KiB); anything near the
	// bound is an attack or a bug.
	MaxMessage = 64 * 1024
	// MaxFDs is how many descriptors one message may carry.
	MaxFDs = 1
	// oobSize is room for the SCM_RIGHTS control message of MaxFDs.
	oobSize = 32

	// CBOR decoding limits for bodies: a body is one map whose values are
	// scalars, byte strings, one nested struct or a short array of them.
	maxNestedLevels  = 6
	maxMapPairs      = 64
	maxArrayElements = 64
)
