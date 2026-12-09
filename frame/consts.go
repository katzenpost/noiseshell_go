package frame

// Wire limits. MaxPayload is the OpenSSH number for one channel data frame
// (PLAN section 3.3); MaxFrameSize bounds the whole encoded envelope.
const (
	// MaxPayload is the largest Bytes field in a data or stderr frame.
	MaxPayload = 32 * 1024
	// maxOverhead is the room allowed for the envelope and body map
	// headers, integer fields and short strings around a full payload.
	maxOverhead = 256
	// MaxFrameSize is the largest encoded envelope the decoder accepts.
	MaxFrameSize = MaxPayload + maxOverhead

	// Decoder depth and cardinality limits. The envelope is one map, a body
	// is one map, and params is one more; the rest is slack. maxMapPairs
	// must hold a pty request's modes map (about fifty RFC 4254 opcodes).
	maxNestedLevels  = 8
	maxMapPairs      = 128
	maxArrayElements = 16

	// MaxFramesPerRecord bounds the batch array of one record on decode;
	// the smallest frame (ping, 5 bytes) would allow about 13000.
	MaxFramesPerRecord = 16384
	// BatchHeaderMax is the longest CBOR array header a batch needs (a
	// two-byte count).
	BatchHeaderMax = 3

	// cborArrayMajor is the CBOR major type of an array, shifted;
	// cborOneByteLen and cborTwoByteLen are the additional-information
	// values for one- and two-byte counts.
	cborArrayMajor = 0x80
	cborOneByteLen = 0x18
	cborTwoByteLen = 0x19
)

// Envelope keys.
const (
	keyKind = 0
	keyBody = 1
)
