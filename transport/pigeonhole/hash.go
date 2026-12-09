package pigeonhole

import "golang.org/x/crypto/blake2b"

// hashBytes is BLAKE2b-256 of b.
func hashBytes(b []byte) [32]byte { return blake2b.Sum256(b) }
