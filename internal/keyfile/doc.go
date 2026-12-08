// Package keyfile reads and writes identity and host key files (PLAN
// section 7). Private keys are PEM with label PEMLabel whose body is
// deterministic CBOR:
//
//	v, kind ("nike"|"kem"), scheme (hpqc name), pub (bytes), comment,
//	kdf {name:"argon2id", salt, t, m_kib, p}, aead "xchacha20poly1305", nonce,
//	ct = AEAD(key, nonce, plaintext = private seed/scalar, aad = all fields above)
//
// Argon2id parameters are stored in the header and capped on decrypt.
// Public key files are hpqc's own PEM format so other hpqc tools read them.
// Stub until phase 1.
package keyfile
