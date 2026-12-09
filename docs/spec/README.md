# noisesh protocol specification

Status: phase 3b draft, 2026-12-09. Sections 1 to 5 and 7 to 12 describe
what the Go reference implementation puts on the wire and on disk today;
sections 1 to 4 and 7 are fixed by test vectors. Section 6 is still open.
Sections 10 to 12 are local protocols, not on the network.
Nothing is frozen until phase 6 (PLAN section 10). This directory is the language-neutral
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

Payloads: the initiator's first encrypted payload (its second message:
message 3 of `XX` and of `pqXX`) is the hello, a CBOR map naming the
account the client asks to log in as (PLAN section 4 step 1):

```cddl
hello = {0: user: tstr .size (1..256)}
```

Vector: `{0: "d"}` encodes as `a1006164`. Every other payload is empty.
The hello is encrypted to the responder's keys and authenticated by the
initiator's static key, so the server learns the requested user and the
client identity together and decides authorization from both. A server
that refuses sends exactly one record after the handshake, a batch of the
single frame `refused` (section 4, kind 18) under its send key, and then
closes; it says nothing else, so a client cannot tell a wrong key from a
nonexistent account. A client that receives `refused` reports
"authentication refused by <host>" and closes. The server keeps the
connection open for up to `RefusedLinger` (5 s) waiting for that close,
so the record is not lost in a transport close racing it. Reference:
`noise/hello.go`, `conn`.

Authentication is the static key; there is no signature anywhere. The
initiator verifies the responder's static key the moment message 2
reveals it, before message 3 would carry the initiator's own static key:
the known_hosts lookup, the `ask` prompt and a pin comparison all happen
there, and a refusal closes the connection without sending message 3, so
an impostor or unknown server never learns which client tried to connect.
The initiator may pin the responder's static public key and fails with
`ErrPeerStatic` if a different one is revealed. The result of a handshake
is: the handshake hash `h`, the peer's static public key, and the two
Split keys `k1` (initiator to responder) and `k2` (responder to
initiator), each 32 bytes (the first 32 bytes of the `HASHLEN` HKDF
outputs, as Noise specifies).

Rekey: a sender appends a `rekey` frame as the last frame of a record and
replaces its sending key with `REKEY(k) = ENCRYPT(k, n = 2^64-1, ad = "",
zeros[32])[0:32]`, and resets the nonce to 0; the receiver does the same to
its receiving state after processing that record. Resetting the nonce
deviates from Noise section 4.2, whose `Rekey()` leaves n unchanged. The
deviation is deliberate and stays until a coordinated wire change with
the Rust implementation; do not change one side alone. The Go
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

## 4. Records and frames

After the handshake every stream carries records. On a bare stream (`tcp`,
`socks`) there is one stream and one multiplexer, inbandmux (4.1). On a
transport with native streams (`quic`) there is one record stream per
channel plus the control stream, nativemux (4.2). The record and frame
encodings are the same; the two differ in which frames travel where.

### 4.1 inbandmux

On a bare stream all traffic after the handshake is a sequence of records:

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
refused      = {}                                         ; kind 18; server to client, once, then close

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
`echo_ack` is phase 5. `refused` is the server's only message to a client
it does not authorize (section 2); it travels like any frame (in a record
on the bare stream, on the control stream of nativemux) and the client
closes the connection on receiving it. A frame for an unknown channel, a
window overrun, a `reply` to no request or a malformed record is a
protocol violation and closes the connection.

Session request bodies (the `params` of `request` with these kinds):

```cddl
pty         = {0: term: tstr, 1: cols: uint, 2: rows: uint, ? 3: xpixels: uint, ? 4: ypixels: uint, ? 5: modes}
modes       = {* opcode => uint}              ; RFC 4254 section 8 opcodes 1-18, 30-42, 50-62, 70-75, 90-93, 128, 129
opcode      = uint .size 1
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

### 4.2 nativemux

On a transport with native streams every transport stream carries records
of the same shape as 4.1, encrypted with that stream's cipher states
(section 3; the control stream uses `k1`, `k2`). Rekey works per stream
exactly as in 4.1. Streams and frames:

- **Control stream** (`ControlStreamID`, the stream the handshake ran on):
  `ping`, `pong`, `global`, `global_reply`, `rekey`. No channel-scoped
  frame travels here.
- **Channel stream**: one per channel, opened by the side opening the
  channel. Its id is the transport stream id, identical on both sides,
  and is the channel id: the `ch` field of every frame on it carries it
  (`peer_ch` in `open_ok` too). The opener's first record is exactly one
  `open`; the acceptor's first record is exactly one `open_ok` or
  `open_err`, after which a refused stream is closed. Then `data`,
  `stderr`, `eof`, `eor`, `close`, `request`, `reply` and `rekey` as in
  4.1, so they stay ordered with the channel's data. `credit` is never
  sent: flow control is the transport's, and a receiver stops reading
  records while it holds more than `InitialWindow` unread bytes for the
  channel. `close` is followed by the stream's half-close (FIN); a bare
  FIN from the peer counts as its `close`. The `window` field of `open`
  and `open_ok` is informational.

A frame on the wrong stream, a first record that is not a single `open`,
or a decryption failure is a protocol violation and closes the
connection. Reference: `mux/nativemux`. Both multiplexers pass the same
suite, `mux/muxtest`.

## 5. Channels

Channel types `session`, `file`, `direct_tcp`, `forwarded_tcp`; `session`
requests are listed in section 4. `file` is phase 4, the forwarding types
are phase 4, `echo_ack` is phase 5.

### 5.1 session

Opened by the client with empty `params`. Requests, in the order a client
sends them: any number of `env`, at most one `pty`, then exactly one of
`exec` or `shell`; `winch` any time after `pty` while the command runs.
The server answers `env` with `true` when the name is on its allowlist
(`accept_env`, default `GIT_PROTOCOL`) and `false` otherwise, and a
client treats `false` as "ignored". A second `exec` or `shell`, a second
`pty`, a `pty` or `winch` with a zero dimension, a `winch` without a
`pty`, `subsystem`, and `exit_status`/`exit_signal` from the client are
answered `false`. `signal` is answered with whether the signal
was delivered.

`exec.command` runs as `<login shell> -c <command>`; `shell` runs the
login shell. The client's channel data is the process's stdin, its
`data` frames are stdout and `stderr` frames are stderr. Half-close: the
client sends `eof` when its stdin ends and the server closes the
process's stdin; when the process has exited and both pipes have drained
the server sends `eof`, then one `exit_status` or `exit_signal` request,
then `close`. A client therefore sees the exit request after the last
output on both multiplexers. A client that closes the channel first
receives no exit request; the server sends the process `SIGHUP`, then
`SIGKILL` after `HangupGrace`. Exit codes a client reports: the status;
`128 + signal number` for `exit_signal`; `255` when the channel ended
without either (as ssh does). Reference: `session`.

With a `pty` the command runs as the session leader of a pseudo-terminal
of the requested size, `TERM` set from `term`, and the terminal's line
discipline set from `modes`: each opcode is an RFC 4254 section 8
terminal mode, its value a control character for the `V*` opcodes (1 to
18), 0 or 1 for the flag opcodes (30 to 93) and a baud rate for 128 and
129. The client fills the map from its own terminal so the remote shell
starts with the same settings; opcodes a platform lacks are skipped on
both sides, and modes the map does not mention keep the pty's defaults.
The terminal's output travels as `data`; `stderr` frames are not used on
a pty session. `eof` from the client is accepted and has no effect on the
terminal. Reference: `term`, `session`.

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
| Hello | section 2 | `{0: "d"}` |
| File mode | | phase 4 |

Regenerate with `go test ./keyfile ./noise -update`.

## 9. Client and server files

All TOML, strictly decoded (unknown keys are errors). Keys are base64
(standard alphabet, padded) of the raw public key bytes; `scheme` is the
canonical hpqc name. Reference: `config`.

`$XDG_CONFIG_HOME/noisesh/known_hosts.toml`, the client's pinned host
keys, one entry per dialed address (the `[[host]]` entry's `address`,
`host:port`):

```toml
[[host]]
address = "build.example.net:7447"
scheme  = "x25519"
key     = "<base64>"
comment = ""        # optional
```

Unknown-host policy follows OpenSSH's `StrictHostKeyChecking` (`-o`):
`ask` (default; refuses without a terminal), `accept-new`, `yes`, `no`. A
known address whose key differs is refused under every policy.

`authorized.toml`, the static keys allowed to log in as one account:

```toml
[[key]]
scheme  = "x25519"
key     = "<base64>"
comment = "laptop"  # optional
```

Which file decides for the account `<user>` depends on how the server
runs. A privileged `noiseshd` reads, in this order and the first one that
exists wins: the operator's `/etc/noisesh/authorized.d/<user>.toml`, else
the user's own `<home>/.config/noisesh/authorized.toml` (the XDG default
path; the server cannot see the user's environment and honours nothing
else). An unprivileged `noiseshd` serves only the account it runs as and
reads that account's `$XDG_CONFIG_HOME/noisesh/authorized.toml`. In every
case the file is read with sshd's strict modes: the file and the directory
holding it must be owned by the account or by root and be neither group
nor world writable, and the file must be a regular file; otherwise the
file is ignored and the login refused. `<user>` must be a plain file name
(no path separator, not starting with a dot) or it is treated as an
unknown account. Reference: `conn.UserAuthorizer`, `conn.StrictModes`.

The host line an operator publishes and `noisesh-keygen host add` reads
(PLAN section 6):

```
noisesh://host:port/#proto=<canonical protocol string>&key=<base64 or PEM public key>
```

The fragment is `application/x-www-form-urlencoded`, so `+`, `/` and `=`
of the base64 are percent-encoded. `host add` pins the key under
`host:port` and writes `protocols/<name>.toml` for the protocol string.
`host add -` reads the line from stdin, for keys (Classic McEliece) whose
line is too long for a command-line argument.

## 10. Connection master

Local to one machine and one user; not part of the network protocol, but
specified so every implementation's `noisesh` can share a connection
with the others'. The first `noisesh` to a tuple listens on

```
$XDG_RUNTIME_DIR/noisesh/master-<hex(BLAKE2b-128("noisesh-master-v1" || 0x00 || address || 0x00 || user || 0x00 || protocol_string || 0x00))>
```

with mode 0600, where `address` is the dialed `host:port`, `user` the
remote account and `protocol_string` the canonical string of section 1.
A later invocation of the same tuple connects and the exchange is records
`u16be length || CBOR` of `{0: kind, 1: body}`:

```cddl
request = {0: command: tstr, ? 1: [* env], ? 2: pty}   ; kind 1, client to master, once, with fds 0, 1, 2 as SCM_RIGHTS on the same sendmsg
winch   = {0: cols, 1: rows, ? 2: xpixels, ? 3: ypixels} ; kind 2, client to master, any number
exit    = {0: code: uint, ? 1: error: tstr}             ; kind 3, master to client, once; ends the exchange
```

`env` and `pty` are the session request bodies of section 4. The master
opens a `session` channel on its connection, runs it with the passed
descriptors as the session's stdin, stdout and stderr (set non-blocking
for the duration, as OpenSSH does), forwards each `winch` as a `winch`
request, and answers `exit` with the code `session` reports (`error` set
and code 255 when the channel ended without a status). The thin client
owns its terminal: raw mode and the `pty` request's modes and size are
its business. The master exits once its own session and every passed-in
session have ended (OpenSSH's `ControlMaster auto` without
`ControlPersist`); `-o ControlMaster=no` neither uses nor becomes one.
A socket nothing listens on is removed by whoever finds it and the
connection is made directly. Reference: `master`.

## 11. Privilege separation

The server is four processes with disjoint address spaces (PLAN section 4,
D3). One binary, `noiseshd`, re-execs itself with a hidden
`--role key|transport|session` for each child and hands each its endowment
as inherited descriptors (`exec.Cmd.ExtraFiles`) and nothing else.
`--no-privsep` runs every role in one process for development. This is
local to one server and is not part of the wire protocol; it is specified
so the three implementations behave alike.

```
 noiseshd (broker; parses config; opens host key file + listener sockets;
           spawns; authorizes; holds no session key and no network byte)
   |-- key        reads/decrypts the host key from an inherited fd; answers
   |              DH and Decapsulate only; sandboxed
   |-- transport  owns the listener sockets; runs every handshake, asking
   |              key for the static operations; relays ciphertext; sandboxed
   |-- session    one per connection, run as the authenticated user;
                  receives the cipher material and the relay; runs channels
```

Flow for one connection: the transport completes the handshake (the static
key operations delegated to key), reads the hello, and asks the broker to
authorize `{user, scheme, client static key}`. On success the broker looks
the account up, spawns a session process as it with one end of a fresh
socketpair, and returns the other end to the transport. The transport
exports the session's cipher material (section 2), sends it to the session
over the socketpair, zeroes its copy, and from then on relays opaque bytes.
The broker never sees a session key; the key holder performs only static
operations on data whose shape it validates.

### 11.1 Role IPC

Each child has a stream socketpair to the process it serves and a separate
log descriptor. Messages are `u32be length || u8 type || CBOR body`, where
the length counts the type byte and the body and may not exceed
`MaxMessage` (`MaxMessageSize` plus 64 KiB, room for a Classic McEliece
public key); one file descriptor may ride as `SCM_RIGHTS`
ancillary data. Bodies are strict deterministic CBOR. A request is answered
by exactly one reply whose type the requester expects; any other type ends
the connection.

The serving side runs a permitted-request state machine like sshd's monitor
(research/01 section 1.3): each request type has a permit bit and an
optional once bit; a request that is unknown, not permitted, oversize, or
whose handler fails is a fatal violation that closes the connection and is
logged, and a once request loses its permit after one dispatch. A handler
may grant further types, which is how a role's state advances.

Transport to key: `info` → `info_reply{scheme, public, kind}`; `dh{peer}`
and `decapsulate{ciphertext}` → `result{secret, ok, err}`. The key checks
the peer or ciphertext length (a wrong length is a transport fault and is
fatal) and reports a crypto failure on valid-sized input as `ok = false`,
which fails one handshake rather than tearing the shared process down.

Broker to transport: the broker sends one `config` (host key identity and
the listener specs) before serving, then answers `authorize{user, scheme,
key}` with `authorize_ok` carrying the transport's socketpair end, or
`authorize_no`. A refusal is an ordinary reply, not a violation.

### 11.2 Session relay

Between the transport and the session the socketpair carries the
connection's ciphertext, which the transport cannot decrypt, so stream
boundaries must survive. The transport first writes a handoff,
`u32be length || CBOR {material, rtt_hint, framed}`, carrying the exported
cipher material (section 2) and the transport's characteristics; the relay
follows on the same socket. For a bare stream (`tcp`, `socks`) the relay is
a plain byte copy. For a multiplexed transport (`quic`) it is framed:

```
relay_frame = u64be stream_id || u8 flag || u32be length || payload
flag        = 0 open / 1 data / 2 fin / 3 reset
```

where `open` announces a stream (opened by the client, so its id is the
real transport stream id and the session's per-stream keys, section 3,
match), `data` carries bytes, `fin` is the sender's half-close and `reset`
ends the stream both ways. The control stream (id 0) is implicit. The
session reconstructs the multiplexer over this relay; a server-initiated
stream open is not carried, as the session role never opens one.

### 11.3 Authorized keys

A privileged `noiseshd` serves every account and reads, first match wins,
`/etc/noisesh/authorized.d/<user>.toml` (the operator's) else
`<home>/.config/noisesh/authorized.toml` (the user's own, the XDG default;
the server cannot see the user's environment and honours nothing else). An
unprivileged `noiseshd` serves only the account it runs as and reads that
account's `$XDG_CONFIG_HOME/noisesh/authorized.toml` (section 9). Every
file is read with sshd-style strict modes: the file and its directory must
be owned by the account or root and be neither group nor world writable,
and the file must be a regular file; otherwise it is ignored and the login
refused. The account name must be a plain file name.

### 11.4 Sandbox matrix

Each role confines itself after setup with the host mechanism; seccomp is
not used (a Go-version-specific allowlist is a liability, research/01
section 1.6). The operator's outer containment (a jail, a chroot) composes
with this.

| OS | key | transport |
|---|---|---|
| FreeBSD | `cap_enter`, per-fd rights | per-fd rights; no `cap_enter` when a listener is datagram (QUIC), because capability mode forbids `sendto` to a client address |
| Linux | Landlock (no paths), `no_new_privs`, `RLIMIT_FSIZE=0` | same, plus a chroot into an empty dir imposed by the broker when root |
| OpenBSD | `pledge("stdio")` | `pledge("stdio")` (compile-checked only) |
| other | none (logged); outer containment only | none (logged) |

The session role is not sandboxed: it runs the user's own programs with the
user's authority.

## 12. Agent protocol

`noisesh-agent` holds decrypted identity keys and performs a handshake's
static key operations so `noisesh` never reads the private key (PLAN
section 5, 5.1, D4). It is local to one machine and one user, not part of
the network protocol, but specified so every implementation's client and
agent interoperate. The socket is `$XDG_RUNTIME_DIR/noisesh/agent.sock`
(mode 0600), overridable with `NOISESH_AUTH_SOCK`. The agent owns the path
as a connection master does (section 10): it holds a flock on
`agent.sock.lock` for its whole life and removes a socket file only while
holding it, after a connect fails, and only if it is a socket. Both ends
check the peer's uid (LOCAL_PEERCRED / SO_PEERCRED) on every connection
and refuse any other uid; at most 32 connections are served at once.
`noisesh-agent` with no arguments daemonises as ssh-agent does and prints
`NOISESH_AUTH_SOCK` and `NOISESH_AGENT_PID` for `eval`; `-D` stays in the
foreground and `-k` stops the agent, after checking that
`NOISESH_AGENT_PID` is the pid the kernel reports for the socket's peer
(SO_PEERCRED on Linux, LOCAL_PEERCRED on FreeBSD, LOCAL_PEERPID on
macOS). There is no agent
forwarding.

Messages are `u32be length || CBOR`, at most `MaxMessage` (32 MiB, room
for Classic McEliece public keys) bytes; a request is a map
`{0: op, …}` and a response `{0: ok, 1: err, 2: secret, 3: identities}`. Operations:

```cddl
op           = uint .size 1
list         = {0: 1}                                   ; -> {identities}
add          = {0: 2, 2: scheme, 3: kind, 4: comment, 5: private, 10: constraints}
remove       = {0: 3, 1: fingerprint}
remove_all   = {0: 4}
lock         = {0: 5, 11: passphrase}
unlock       = {0: 6, 11: passphrase}
dh           = {0: 7, 1: fingerprint, 6: peer, 8: dest, 9: binding}   ; -> {secret}
decapsulate  = {0: 8, 1: fingerprint, 7: ciphertext, 8: dest, 9: binding} ; -> {secret}

binding      = {? 0: protocol_hash, ? 1: peer_static, ? 2: handshake_hash}
constraints  = {? 0: [* host], ? 1: confirm: bool, ? 2: lifetime_seconds: uint .size 4}  ; 0 or absent: no lifetime
identity     = {0: fingerprint, 1: scheme, 2: kind, 3: comment, 4: public}
```

`add` carries the decrypted private material (`noisesh-agent add` decrypts
the key file client-side, like ssh-add); the agent re-derives the public
key and keys the identity by its fingerprint (section 7). A reply never
carries private material. `dh` and `decapsulate` carry the session binding
(PLAN D4): the protocol instance hash (the prologue's first 32 bytes,
section 2), the peer's static public key, and the handshake hash so far
(empty in this phase, because nyquist exposes no mid-handshake hash
accessor, the same seam as the Split keys in section 2). The agent logs the
binding and enforces the key's constraints: `dest` (the dialed host:port)
or a protocol-string constraint matched against `binding.protocol_hash`
(an `add` is refused if its host list repeats a destination, also spelled
differently, or has an entry that is neither host:port with a port in
1..65535 nor a canonical protocol string of the key's own kind and scheme);
`confirm`, which prompts on the agent's controlling terminal (failing after
30 s without an answer) and refuses
with none; and `lifetime`, after which the key is removed. A locked agent
returns an empty `list` and refuses every operation but `unlock`; as with
ssh-agent, locking hides the keys but does not remove them from the
agent's memory. The lock passphrase is kept as Argon2id(passphrase, salt)
with a random 16-byte salt and the key file's default parameters (section
7), compared in constant time, and the nth failed `unlock` since the last
good one is answered after n × 100 ms (n capped at 100).
Reference: `agent`.
