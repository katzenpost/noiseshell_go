// Package noise runs a Noise or PQ Noise handshake for a protocol.Instance
// through nyquist and gives back a Session: two transport cipher states,
// the handshake hash and the peer's static public key (PLAN section 3.2).
//
// The instance maps to nyquist as: pattern XX (kind noise, NIKE through
// nyquist's dh.FromNIKE) or pqXX (kind pqnoise, hpqc KEM directly), cipher
// ChaChaPoly or AESGCM, hash BLAKE2b, BLAKE2s, SHA256 or SHA512. The
// prologue is BLAKE2b-256(canonical protocol string) followed by the
// transport's channel-binding bytes, so peers with different instances or
// bindings fail with ErrProtocolMismatch before any application byte.
//
// The local static key is an agent.NIKEBackend or agent.KEMBackend, never
// raw key material: every es, se, ss (DH) or skem (decapsulate) operation
// on the static key goes through that interface, which is what lets phase 3
// move the key into noisesh-agent. nyquist already permits this for DH
// (dh.Keypair is an interface) but not for KEM; see docs/spec/README.md,
// "nyquist delegation", for the wrapper used here and the change nyquist
// needs.
//
// Transport encryption uses this package's own CipherState (Noise
// CipherState semantics: 64-bit nonce, Rekey) keyed from the raw Split keys,
// because per-stream key derivation (StreamCipher, PLAN D1) needs the raw
// keys and nyquist does not expose them. The handshake messages and
// inbandmux records both carry a u32be length prefix and may be up to
// MaxMessageSize (4 MiB, above Noise's 65535 so that Classic McEliece
// fits); record batching still targets DefaultRecordSize.
package noise
