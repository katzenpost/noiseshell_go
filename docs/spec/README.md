# noisesh protocol specification (skeleton)

Status: skeleton, phase 0. Nothing here is normative yet. This directory is
the language-neutral specification that `noisesh_go` (the reference
implementation), `noisesh_lean` and `noisesh_rust` all implement (PLAN D6,
section 13). Frame layouts are written in CDDL (RFC 8610). Test vectors live
beside the sections that define them and are generated and checked by every
implementation.

Design rationale lives in [../PLAN.md](../PLAN.md); this document records
only what goes on the wire and on disk.

## 1. Protocol instance

TODO. The `[protocol]` table (kind, kem | nike, cipher, hash), the fixed
patterns `pqXX` and `XX`, the canonical string
`Noise_<pattern>_<scheme>_<cipher>_<hash>`, and how its hash enters the
Noise prologue. Reference: `internal/protocol`.

## 2. Handshake

TODO. XX / pqXX message flow over the transport stream, the first encrypted
payload (requested username), the prologue (protocol string hash plus the
transport's channel binding when present), transport-binding rules, rekey.

## 3. Per-stream keys

TODO. On multiplexed transports every channel stream derives its own Noise
cipher states from the handshake result. The derivation is a Noise
extension that must be specified and vectored here (PLAN section 11).

## 4. Frames

TODO. CDDL for the envelope `{0: kind, 1: body}` and every kind in
`internal/frame`:

```cddl
; placeholder
frame = { 0: kind, 1: body }
kind = uint .size 1
body = {* uint => any }
```

Limits: 32 KiB maximum data payload, 2 MiB initial window (inbandmux).

## 5. Channels

TODO. Channel types `session`, `file`, `direct_tcp`, `forwarded_tcp`;
session requests; half-close (`eof`, `eor`); exit status; `echo_ack`.

## 6. File mode

TODO. The 9P-style directory-handle-plus-component model, hello frame
limits, request/reply kinds, attributes, error codes (PLAN section 3.4).

## 7. Key file format

TODO. PEM label `NOISESH PRIVATE KEY`; CBOR body fields; Argon2id
parameters and caps; XChaCha20-Poly1305 with the header as associated
data. Reference: `internal/keyfile`.

## 8. Test vectors

TODO. One subdirectory per layer: key files, protocol strings, handshake
transcripts, per-stream key derivation, frames, file-mode requests.
