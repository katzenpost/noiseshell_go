package inbandmux

import "github.com/katzenpost/noiseshell_go/noise"

const (
	// MaxRecordSize is the largest record body (ciphertext) a receiver
	// accepts.
	MaxRecordSize = noise.MaxMessageSize
	// aeadOverhead is the tag of both Noise ciphers.
	aeadOverhead = 16
	// MaxRecordPlaintext is the largest CBOR batch a record can carry.
	MaxRecordPlaintext = MaxRecordSize - aeadOverhead
	// DefaultRecordPlaintext is the batch size the coalescer fills before
	// it sends a record (about 64 KiB); larger records are legal but only
	// add latency and buffering.
	DefaultRecordPlaintext = noise.DefaultRecordPlaintext
	// MaxFramesPerRecord bounds the batch array on decode; the smallest
	// frame (ping, 5 bytes) would allow about 13000.
	MaxFramesPerRecord = 16384
	// arrayHeaderMax is the longest CBOR array header a batch needs (two
	// byte count).
	arrayHeaderMax = 3

	// RekeyAfterBytes is the plaintext budget of a send cipher state before
	// the mux appends a rekey frame and rekeys (PLAN section 3.2). It is
	// far below the nonce limit; time-based rekey belongs to phase 2's
	// connection management.
	RekeyAfterBytes = 1 << 30

	// cborArrayMajor is the CBOR major type of an array, shifted.
	cborArrayMajor = 0x80
	cborOneByteLen = 0x18
	cborTwoByteLen = 0x19
)
