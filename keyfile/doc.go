// Package keyfile reads and writes identity and host key files (PLAN
// section 7). Private keys are PEM with label PEMLabel whose body is
// deterministic CBOR (RFC 8949 core deterministic encoding, text keys):
//
//	v, kind ("nike"|"kem"), scheme (hpqc name), pub (bytes), comment,
//	kdf {name:"argon2id", salt, t, m_kib, p}, aead "xchacha20poly1305", nonce,
//	ct = AEAD(key, nonce, plaintext = private, aad = CBOR(header))
//
// where header is the map of every field above ct, key =
// Argon2id(passphrase, salt, t, m_kib, p, 32 bytes) and private is the raw
// NIKE private key or, for a KEM, the DeriveKeyPair seed. Argon2id
// parameters are stored in the header and capped on decrypt. Public key
// files are hpqc's own PEM format (kem/pem, nike/pem) so other hpqc tools
// read them. The test vector in testdata/vectors.json fixes the format for
// the Lean and Rust implementations.
package keyfile
