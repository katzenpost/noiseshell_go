package ipc

import "github.com/katzenpost/noiseshell_go/noise"

const (
	// HeaderSize is the u32be length plus the type byte.
	HeaderSize = 5
	// MaxMessage is the hard bound on the type byte plus body of one
	// message, both ways. The largest legitimate messages carry a static
	// public key (the broker's Config, the key role's KeyInfoReply, an
	// Authorize request): 1357856 bytes for mceliece8192128-X25519, and in
	// general no more than a Noise handshake message. A KEM ciphertext
	// is smaller still. Anything above the bound is an attack or a bug.
	MaxMessage = noise.MaxMessageSize + 64<<10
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
