// Package frame defines the CBOR frames of the channel layer (PLAN section
// 3.3) and the one encoder and one decoder every frame goes through.
//
// Every frame on the wire is an envelope map {0: kind, 1: body} where body
// is the kind's struct encoded as a CBOR map, nested in place. Struct fields use
// integer keys (keyasint) so the Lean and Rust implementations can read one
// CDDL definition (docs/spec). Encoding is deterministic (RFC 8949 core
// deterministic encoding); decoding is strict: size-limited, duplicate map
// keys and indefinite-length items rejected, tags forbidden, unknown fields
// rejected.
//
// On nativemux the data, stderr, credit, eof and eor kinds are not used
// because the transport stream carries them; inbandmux uses all kinds.
package frame
