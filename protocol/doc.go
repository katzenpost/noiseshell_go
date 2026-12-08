// Package protocol turns the [protocol] TOML table into a protocol
// instance: a kind (pqnoise or noise), one hpqc KEM or NIKE scheme name, a
// Noise cipher and a Noise hash. From the instance it derives the canonical
// Noise protocol string, for example
//
//	Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b
//	Noise_XX_x25519_ChaChaPoly_BLAKE2b
//
// and parses such a string back into an instance (noisesh-keygen protocol
// import). The handshake pattern is not configurable: the kind selects
// DefaultPQPattern or DefaultClassicalPattern (PLAN D7).
//
// Scheme names are validated against hpqc's kem/schemes and nike/schemes
// registries; noisesh never names a concrete scheme in code. Phase 1 adds
// the mapping from an Instance to a nyquist handshake configuration.
package protocol
