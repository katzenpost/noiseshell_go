# noisesh protocol specification

Status: phase 1 draft, 2026-12-08. Sections 1 to 4, 7 and 8 describe what
the Go reference implementation puts on the wire and on disk today and are
fixed by test vectors; sections 5 and 6 are still open. Nothing is frozen
until phase 6 (PLAN section 10). This directory is the language-neutral
specification that `noiseshell_go`, `noiseshell_lean` and `noiseshell_rust`
all implement (PLAN D6, section 13). Frame layouts are written in CDDL
(RFC 8610). Test vectors live in the Go package `testdata` directories
listed in section 8 and are generated and checked by every implementation.

Design rationale lives in [../PLAN.md](../PLAN.md); this document records
only what goes on the wire and on disk.

Conventions: `u16be`/`u32be`/`u64be` are big-endian unsigned integers; `||` is
byte concatenation; CBOR is always RFC 8949 core deterministic encoding on
output and strictly decoded on input (no indefinite lengths, no tags, no
duplicate keys, unknown map keys rejected, well-formed UTF-8).

## 1. Protocol instance

A protocol instance is the `[protocol]` TOML table:

```toml
[protocol]
name   = "pq-default"       # human label; not part of the wire identity
kind   = "pqnoise"          # pqnoise | noise
kem    = "MLKEM768-X25519"  # hpqc kem/schemes name; required for pqnoise
nike   = "x25519"           # hpqc nike/schemes name; required for noise
cipher = "ChaChaPoly"       # ChaChaPoly | AESGCM
hash   = "BLAKE2b"          # BLAKE2b | BLAKE2s | SHA256 | SHA512
```

The handshake pattern is not a field. `kind = "pqnoise"` selects `pqXX`,
`kind = "noise"` selects `XX` (PLAN D7). Scheme names are looked up
case-insensitively in hpqc's registries and spelled canonically in the
protocol string.

The canonical protocol string is Noise's own convention:

```
Noise_<pattern>_<scheme>_<cipher>_<hash>
Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b
Noise_XX_x25519_ChaChaPoly_BLAKE2b
```

Parsing the string back accepts only `pqXX` and `XX`. Reference:
`protocol`; vectors: `protocol/instance_test.go`.

## 2. Handshake

The handshake is Noise revision 34 (`XX`) or PQNoise (`pqXX`) exactly as
nyquist implements them, with the hpqc KEM used directly as the PQNoise
KEM and any hpqc NIKE used as the Noise DH function (`DHLEN` = public key
size, `DH()` = `DeriveSecret`).

Patterns:

```
XX:    -> e
       <- e, ee, s, es
       -> s, se

pqXX:  -> e
       <- ekem, s
       -> skem, s
       <- skem
```

Prologue:

```
prologue = BLAKE2b-256(protocol_string) || binding
```

where `protocol_string` is the canonical string of section 1 and
`binding` is the transport's channel-binding bytes (`Conn.Binding()`:
the TLS exporter on QUIC, empty on `tcp` and `socks`). Two peers whose
instance or binding differ therefore fail with an AEAD error on the first
encrypted token and never exchange application data; implementations
report this as "protocol mismatch". A peer that closes the connection
during the handshake is reported the same way, since before any
application byte that is the only thing it can mean.

Framing on the transport stream: every handshake message is sent as
`u32be length || message`, the same record shape as section 4.
`MaxMessageSize` is 4 MiB (4194304 bytes) instead of Noise's 65535, for
handshake and transport messages alike, so that every hpqc KEM fits: the
largest pqXX message (message 3: encrypted ciphertext, encrypted static
public key, payload tag) of `mceliece8192128-X25519` is 1358144 bytes
plus the payload. A receiver rejects a length above `MaxMessageSize`
before reading the message. A KEM whose messages would not fit is
rejected before the handshake starts (`ErrSchemeTooLarge`); no
registered scheme is.

Payloads: phase 1 sends empty payloads. Phase 2 puts the requested
username in the initiator's first encrypted payload (message 3 of `XX`
and `pqXX`).

Authentication is the static key; there is no signature anywhere. The
initiator may pin the responder's static public key and fails with
`ErrPeerStatic` if a different one is revealed. The result of a handshake
is: the handshake hash `h`, the peer's static public key, and the two
Split keys `k1` (initiator to responder) and `k2` (responder to
initiator), each 32 bytes (the first 32 bytes of the `HASHLEN` HKDF
outputs, as Noise specifies).

Rekey: a sender appends a `rekey` frame as the last frame of a record and
replaces its sending key with `REKEY(k) = ENCRYPT(k, n = 2^64-1, ad = "",
zeros[32])[0:32]`, nonce back to 0 (Noise 4.2 default); the receiver does
the same to its receiving state after processing that record. The Go
implementation rekeys after `RekeyAfterBytes` = 1 GiB of plaintext per
direction; a time budget is phase 2.

Reference: `noise`. Vectors: `noise/testdata/handshake.json`
(section 8).

### nyquist delegation

PLAN section 9 asks for the smallest nyquist change that lets an agent
hold the static key. Findings from nyquist v0.0.13, `handshakestate_dh.go`
and `handshakestate_kem.go`:

- **DH (XX): no change needed.** `DHConfig.LocalStatic` is a `dh.Keypair`
  interface and the `es`, `se`, `ss` tokens call `Keypair.DH(peerPublic)`.
  noisesh supplies a `Keypair` whose `DH` calls `agent.NIKEBackend.DH`,
  whose `Public` returns the backend's public key and whose
  `MarshalBinary` fails (`noise/delegate.go`, `remoteDH`).
- **KEM (pqXX): no hook.** `KEMConfig.LocalStatic` is an hpqc
  `kem.PrivateKey`, and the `skem` token decapsulates through
  `kem.Dec(hs.kem.s, ct)` = `privateKey.Scheme().Decapsulate(privateKey,
  ct)`. The private key's *scheme* performs the operation, so the only
  seam is a `kem.Scheme` wrapper (`delegatingKEM`) installed as
  `Protocol.KEM` that forwards everything to the real scheme except
  `Decapsulate` when the private key is the delegated static
  (`remoteKEM`), which it sends to `agent.KEMBackend.Decapsulate`. This
  works without forking and changes no bytes on the wire, but it relies
  on nyquist dispatching through `privateKey.Scheme()`.

  Proposed change to nyquist: in `handshakestate.go` make `kemState.s` an
  interface
  ```go
  type StaticKEM interface {
      Public() kem.PublicKey
      Decapsulate(ct []byte) ([]byte, error)
  }
  ```
  with an adapter from `kem.PrivateKey` used when `KEMConfig.LocalStatic`
  is set, and a new `KEMConfig.LocalStaticDecapsulator StaticKEM` field;
  `onReadTokenSkem` calls `hs.kem.s.Decapsulate(ct)` (after the existing
  `CiphertextSize` length check) instead of `kem.Dec`. `onWriteTokenS_KEM`
  and `handlePreMessages` already only call `Public()`.
- **Split keys: no accessor.** `HandshakeStatus.CipherStates` are keyed
  `CipherState`s whose key `k` is unexported, and `onDone` resets the
  `SymmetricState` after `Split`, so the raw `k1`, `k2` that per-stream
  derivation (section 3) needs are not reachable. noisesh captures them
  with a `cipher.Cipher` wrapper (`noise/recorder.go`) that
  records the last two keys passed to `Cipher.New`, which `Split` calls
  for `cs1` then `cs2`. Proposed change: add `HandshakeStatus.SplitKeys
  [2][]byte` (or `SymmetricState.SplitRaw()`), filled in `onDone` before
  `Reset`. A test cross-checks the captured keys against a plain nyquist
  run (`noise/vector_test.go`).
- **Deterministic pqXX transcripts are impossible today.** nyquist's
  `kem.Enc` ignores its `genRand` argument and calls hpqc's randomized
  `Encapsulate`; hpqc's `EncapsulateDeterministically` returns "not
  implemented". The committed transcripts are therefore `XX` only. For a
  pqXX vector hpqc needs seeded encapsulation and nyquist must pass its
  RNG through.

## 3. Per-stream keys

On a multiplexed transport (QUIC) every channel is a transport stream with
its own cipher states (PLAN D1). Stream 0, the control stream, and the
single stream of the in-band mux use `k1` and `k2` directly. Every other
stream `id` (a `u64`) uses

```
key_dir(id) = BLAKE2b-256(key = k_dir, msg = "noisesh-stream-v1" || u64be(id))
```

where `k_dir` is the Split key of the same wire direction (`k1` for
initiator to responder, `k2` for responder to initiator) and BLAKE2b-256
is BLAKE2b with a 32-byte output in keyed mode (RFC 7693). Each stream's
nonce starts at 0 and streams rekey independently. Fixed-input check:
`k = 0x01 * 32, id = 1` gives
`56afb36214e6c119386e9ff08ec2afc615ed7ca2c7a63372d8674b9645ecff80`.
Reference: `noise/stream.go`; vectors: the `stream_keys` of
`noise/testdata/handshake.json`.

## 4. Records and frames (inbandmux)

On a bare stream (`tcp`, `socks`) all traffic after the handshake is a
sequence of records:

```
record     = u32be length || ciphertext      ; length = len(ciphertext) <= MaxMessageSize (4 MiB)
ciphertext = ENCRYPT(k_dir, n, ad = "", plaintext)
plaintext  = CBOR array of frame             ; see below
```

The nonce `n` is the sending cipher state's counter. A record carries any
number of frames from any channels (the coalescer batches them, PLAN
3.3a); the array has at most 16384 elements. Senders batch frames into
records of about 64 KiB (`DefaultRecordSize`, 65535 bytes of
ciphertext) to keep latency and buffering low; receivers accept any
record up to `MaxMessageSize`. A record whose last frame is
`rekey` is the last under the current key (section 2).

Frames:

```cddl
frame = {0: kind, 1: body}
kind  = uint .size 1
body  = open / open_ok / open_err / data / stderr / credit / eof / eor / close
      / request / reply / global / global_reply / rekey / ping / pong / echo_ack

ch     = uint .size 4           ; the RECIPIENT's channel id (RFC 4254 style)
params = {* uint => any}        ; opaque; the channel type or request kind defines it

open         = {0: ch, 1: tstr, 2: window, ? 3: params}   ; kind 1; ch is the OPENER's id
open_ok      = {0: ch, 1: peer_ch, 2: window}             ; kind 2; ch = opener's id, peer_ch = acceptor's id
open_err     = {0: ch, 1: code, 2: tstr}                  ; kind 3
data         = {0: ch, 1: bstr .size (0..32768)}          ; kind 4
stderr       = {0: ch, 1: bstr .size (0..32768)}          ; kind 5
credit       = {0: ch, 1: uint .size 4}                   ; kind 6; grants n more bytes
eof          = {0: ch}                                    ; kind 7; sender writes no more
eor          = {0: ch}                                    ; kind 8; sender reads no more
close        = {0: ch}                                    ; kind 9
request      = {0: ch, 1: id, 2: tstr, ? 3: params}       ; kind 10
reply        = {0: ch, 1: id, 2: bool, ? 3: params}       ; kind 11
global       = {0: id, 1: tstr, ? 2: params}              ; kind 12
global_reply = {0: id, 1: bool, ? 2: params}              ; kind 13
rekey        = {}                                         ; kind 14
ping         = {}                                         ; kind 15
pong         = {}                                         ; kind 16
echo_ack     = {0: ch, 1: uint .size 8}                   ; kind 17; input sequence number

window  = uint .size 4
peer_ch = uint .size 4
id      = uint .size 4
code    = uint .size 4    ; 1 unknown type, 2 refused, 3 resource
```

An encoded frame is at most 32768 + 256 bytes. `data` and `stderr` bytes
count against the receiver's window for that channel, 2 MiB at open
(`window` in `open` and `open_ok` announces it); the receiver sends
`credit` after consuming half. After `eof` the sender sends no `data` or
`stderr`; after receiving `eor` a sender's writes fail; `close` ends both
directions and is answered with `close`. Every `request` is answered with
one `reply` carrying the same `id`; ids are per channel per sender.
`global` requests are not defined in v1 and are answered `false`. After
sending `close` a side sends nothing further on that channel and ignores
what still arrives for it until the peer's `close`; the peer drops the
channel on receiving `close`.
`echo_ack` is phase 5. A frame for an unknown channel, a window overrun, a
`reply` to no request or a malformed record is a protocol violation and
closes the connection.

Session request bodies (the `params` of `request` with these kinds):

```cddl
pty         = {0: term: tstr, 1: cols: uint, 2: rows: uint, ? 3: xpixels: uint, ? 4: ypixels: uint}
env         = {0: name: tstr, 1: value: tstr}
shell       = {}
exec        = {0: command: tstr}
subsystem   = {0: name: tstr}
winch       = {0: cols: uint, 1: rows: uint, ? 2: xpixels: uint, ? 3: ypixels: uint}
signal      = {0: name: tstr}                     ; without the SIG prefix
exit_status = {0: status: uint}
exit_signal = {0: signal: tstr, ? 1: core_dumped: bool, ? 2: message: tstr}
```

Reference: `frame`, `mux/inbandmux`, `channel`.
Vectors: `ping` encodes as `a2000f01a0`; `exec{"ls"}` params as
`a100626c73`; `exit_status{0}` as `a10000`.

## 5. Channels

Channel types `session`, `file`, `direct_tcp`, `forwarded_tcp`; `session`
requests are listed in section 4. Execution semantics (PTY allocation,
exit status propagation, `echo_ack`) are phase 2 and 5. TODO.

## 6. File mode

TODO. The 9P-style directory-handle-plus-component model, hello frame
limits, request/reply kinds, attributes, error codes (PLAN section 3.4).
Phase 4.

## 7. Key file format

A private key file is PEM with label `NOISESH PRIVATE KEY` whose body is
deterministic CBOR with text keys:

```cddl
keyfile = {
  "v": 1,
  "kind": "nike" / "kem",
  "scheme": tstr,            ; canonical hpqc scheme name
  "pub": bstr,               ; public key bytes
  "comment": tstr,
  "kdf": {"name": "argon2id", "salt": bstr .size 16, "t": uint, "m_kib": uint, "p": uint},
  "aead": "xchacha20poly1305",
  "nonce": bstr .size 24,
  "ct": bstr,
}
```

```
key = Argon2id(passphrase, salt, t, m_kib, p, 32 bytes)      ; RFC 9106, version 0x13
aad = CBOR(keyfile without "ct")                             ; deterministic encoding
ct  = XChaCha20-Poly1305(key, nonce, plaintext = private, aad)
```

`private` is the raw NIKE private key (`kind = "nike"`) or the KEM
`DeriveKeyPair` seed (`kind = "kem"`); the public key is re-derived on
decrypt and must equal `pub`. Defaults: `t = 3`, `m_kib = 65536`, `p = 4`
(RFC 9106 second recommended set). A decoder refuses `t > 48`, `m_kib >
1048576` or `p > 64` before deriving anything, and both encoder and
decoder refuse `m_kib < 8 * p` (RFC 9106; some implementations silently
raise it instead, which would derive a different key). An empty passphrase is a
valid input. Because the header is associated data, a wrong passphrase
and a tampered header are the same failure.

Public key files are hpqc's PEM: label `<SCHEME NAME UPPERCASED> PUBLIC
KEY`, body the raw public key bytes, as written by hpqc's `kem/pem` and
`nike/pem`.

Fingerprint: `"BLAKE2b:" || base64_nopad(BLAKE2b-256(scheme || pub))`
with `scheme` the canonical name and standard base64 alphabet without
padding, as `SHA256:` fingerprints in OpenSSH.

Reference: `keyfile`; vectors: `keyfile/testdata/vectors.json`.

## 8. Test vectors

| Layer | File | Contents |
|---|---|---|
| Protocol strings | `protocol/instance_test.go` | table of instances and strings |
| Key files | `keyfile/testdata/vectors.json` | fixed private material, salt, nonce, passphrase and KDF parameters; expected PEM and fingerprint, for `x25519` and `MLKEM768-X25519` |
| Handshake | `noise/testdata/handshake.json` | `XX` transcripts for `x25519_ChaChaPoly_BLAKE2b` and `x25519_AESGCM_SHA256` (with a binding): static private keys, RNG bytes consumed, messages, handshake hash, `k1`, `k2`; a `pqXX` entry with static keys and prologue only (section 2) |
| Per-stream keys | same file, `stream_keys` | derived keys for stream ids 1, 2, 7, 2^32 in both directions |
| Frames | section 4 | `ping`, `exec`, `exit_status` encodings |
| File mode | | phase 4 |

Regenerate with `go test ./keyfile ./noise -update`.
