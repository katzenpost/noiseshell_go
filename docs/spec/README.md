# noisesh protocol specification

Status: phase 4c draft, 2026-12-09. Sections 1 to 13 describe what the Go
reference implementation puts on the wire and on disk today; sections 1
to 4, 6 and 7 are fixed by test vectors.
Sections 10 to 12 are local protocols, not on the network; section 13 is
the experimental mixnet transport, built only with `-tags pigeonhole`.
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
echo_ack     = {0: ch, 1: input_seq, 2: output_offset}    ; kind 17
input_seq     = uint .size 8   ; data bytes the client has sent on the channel
output_offset = uint .size 8   ; data bytes the sender queued on the channel before this frame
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
`global` requests defined in v1 are `tcpip_forward` and
`cancel_tcpip_forward` (section 5.2); any other kind is answered `false`. After
sending `close` a side sends nothing further on that channel and ignores
what still arrives for it until the peer's `close`; the peer drops the
channel on receiving `close`.
`echo_ack` is described in section 5.1. `refused` is the server's only message to a client
it does not authorize (section 2); it travels like any frame (in a record
on the bare stream, on the control stream of nativemux) and the client
closes the connection on receiving it. A frame for an unknown channel, a
window overrun, a `reply` to no request or a malformed record is a
protocol violation and closes the connection.

**Coalescing (sender behaviour, PLAN 3.3a).** Frames wait in the sender's
queues for one record. A record leaves when it is full, when the send
clock fires (mosh's clock: the transport's RTT hint over 2, clamped to
[20 ms, 250 ms] except that above 500 ms the clock is simply RTT/2, after
an 8 ms collection delay following the first new frame), or at once when
a **control frame** is queued: `open`, `open_ok`, `open_err`, `request`,
`reply`, `global`, `global_reply`, `eof`, `eor`, `close`, `refused`,
`ping`, `pong`. The data queued before the control frame leaves in the
same record; `data`, `stderr` and `credit` alone wait for the clock. This
keeps a small exec to one round trip per request on a transport whose
clock is seconds (a high-latency link) without changing how keystrokes
and bulk bytes batch.

A record is filled from three sources in order: first the frames with no
ordering relation to any channel's frames (`credit`, `global`,
`global_reply`, `ping`, `pong`), then the queued frames of `session`
channels, then those of every other channel type, channels of one class
taken in rotation. So that a `session` channel with a record's worth always
queued cannot starve the others, a record that carried no frame of the
other channels while some were queued is followed by one that first
leaves room for the first queued frame of the next such channel, fills
with the first two sources up to that room, adds that frame and then
fills what is left; no channel waits more than one record for another's
turn. **Order within a channel is preserved**: `open`,
`open_ok`, `open_err`, `data`, `stderr`, `eof`, `eor`, `close`, `request`
and `reply` of one channel are sent in the order they were produced, so the
`exit_status` request of 5.1 always follows the last output. A receiver
may therefore not assume any order between channels, nor between a
control frame and another channel's data, but may rely on the order of
frames within a channel. The receiver side is unaffected: every order a
sender may produce is a valid sequence of frames.

Session request bodies (the `params` of `request` with these kinds):

```cddl
pty         = {0: term: tstr, 1: cols: uint, 2: rows: uint, ? 3: xpixels: uint, ? 4: ypixels: uint, ? 5: modes, ? 6: echo_ack: bool}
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
Vectors: `ping` encodes as `a2000f01a0`; `echo_ack{ch 9, input_seq 5,
output_offset 2}` as `a2001101a3000901050202`; `exec{"ls"}` params as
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
  `stderr`, `eof`, `eor`, `close`, `request`, `reply`, `echo_ack` and
  `rekey` as in 4.1, so they stay ordered with the channel's data. `credit` is never
  sent: flow control is the transport's, and a receiver stops reading
  records while it holds more than `InitialWindow` unread bytes for the
  channel. `close` is followed by the stream's half-close (FIN); a bare
  FIN from the peer counts as its `close`. The `window` field of `open`
  and `open_ok` is informational.

A frame on the wrong stream, a first record that is not a single `open`,
or a decryption failure is a protocol violation and closes the
connection. Reference: `mux/nativemux`. Both multiplexers pass the same
suite, `mux/muxtest`.

**Roaming (phase 5c).** On `quic` the client may move the connection to a
new local UDP socket at any time by QUIC connection migration (RFC 9000
section 9: a new path is probed with PATH_CHALLENGE and switched to once
validated); streams, cipher states and channels are unaffected, and the
server needs nothing from this protocol to follow. `noisesh` does so, as
mosh hops ports, when an interactive session has heard nothing from the
server (no output, no `pong` to the `ping` it sends every 3 s) for 10 s,
and again every 10 s while that lasts; after 6.5 s of silence it shows
mosh's "Last contact N seconds ago" banner on the top row, which the
next output takes down. Reference: `transport/quic` (`Conn.Migrate`),
`session`, `predict`.

## 5. Channels

Channel types `session`, `file`, `direct_tcp`, `forwarded_tcp`; `session`
requests are listed in section 4, the forwarding types in 5.2, `file` in
section 6. `echo_ack` is a session frame, section 5.1.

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

**Echo acknowledgement (phase 5b, research/04 part 1).** A client that
predicts local echo sets `echo_ack: true` in its `pty` request; without
it the server sends no `echo_ack` and the stream is unchanged. The
input sequence number is a byte offset: the number of `data` bytes the
client has sent on the channel. When input bytes up to offset N have
been written to the pseudo-terminal (every write of them has returned,
so a blocking or partial write delays the clock) for 50 ms (mosh's
`ECHO_TIMEOUT`), the server sends `echo_ack` with `1: N` and `2: M` on
the channel, where M is the number of `data` bytes it has queued on the
channel so far: the frame follows every `data` frame carrying output it
read from the terminal before then and precedes any it reads after. It
acknowledges only offsets that grew, and coalesces several into the
newest. The frame waits for the send clock like `data` (4.1). It means:
the first M bytes of output show the effect of the input before N, if
it has one. `2: M` is the frame's position in the data stream, and since
a channel's frames are ordered it equals the number of `data` bytes the
receiver has had on the channel when the frame arrives; any other value
is a protocol violation. The receiver drops an `echo_ack` whose input
sequence number is not above the newest it accepted (a duplicate or a
decrease), reports the marker when its reader reaches position M, and
lets a newer marker supersede older ones at or after its position; the
frame carries no lifecycle and is ignored on a channel no longer
readable.

The client's use of it is not part of the protocol; `noisesh` follows
mosh's prediction engine (`--predict=adaptive|always|never|experimental`,
reference `predict`): it models the screen from the output, predicts
printable characters, backspace and left/right arrows in epochs that are
shown only once one prediction in them is confirmed by an `echo_ack`,
and draws them over the terminal between output writes, restoring the
cells before the next output so the byte stream (and scrollback) is
untouched. Output that changes the screen size, switches to or from the
alternate screen, sets a scroll region or changes autowrap, insert,
origin or the character sets drops every prediction. Its round-trip
estimate comes from `ping` every 3 s.

**Output pacing (PLAN 3.4, phase 5a).** The server never buffers a
session's output beyond the channel's flow control: when the credit
window (4.1) or the transport stream's window (4.2) is exhausted, the
server stops reading the pipe or the pseudo-terminal, and the program
blocks on its write as it would on a slow terminal. The server holds at
most one window of output per channel, so its memory is bounded and a
`signal` request, or a `^C` byte on a pty, reaches the program at once,
the client's direction being uncongested; what the client then still
receives is the window already in flight, nothing more. On nativemux the
client's keystrokes and the control stream are unaffected by a flooding
channel; on inbandmux they are sent ahead of other channels' queued data
(4.1), but a flooding channel's own `reply`, `eof` and `exit_status` wait
behind its own queued window, which is the ordering guarantee of this
section. This is the mosh property the plan keeps (Ctrl-C works, memory
is bounded) without mosh's skipping of intermediate screen states, which
a byte stream cannot do. Reference: `session`, `mux/inbandmux`.

### 5.2 direct_tcp and forwarded_tcp

TCP port forwarding, RFC 4254 section 7 reduced to our frames (phase
4b). Both multiplexers carry the channels like any other; the bytes of the
TCP connection are the channel's `data` in each direction, `stderr` is not
used, and each half-close propagates: the connection's EOF becomes `eof`
on the channel and the channel's `eof` becomes a shutdown of the
connection's write side.

`direct_tcp` is opened by the client (ssh's `-L` and `-D`): the server
connects to `host:port` and bridges.

```cddl
direct_tcp_params    = {0: host: tstr, 1: port: uint, ? 2: orig_host: tstr, ? 3: orig_port: uint}
forwarded_tcp_params = {0: bind_addr: tstr, 1: bind_port: uint, ? 2: orig_host: tstr, ? 3: orig_port: uint}
tcpip_forward        = {0: addr: tstr, 1: port: uint}          ; global request and cancel_tcpip_forward
tcpip_forward_reply  = {0: port: uint}                         ; the port bound (the requested one, or the allocated one for 0)
```

`forwarded_tcp` is opened by the server for each connection it accepts
on a listener the client asked for with the `tcpip_forward` global
request (ssh's `-R`): `addr` and `port` as the client named them (`""`
and `localhost` are the loopback address; `*`, `0.0.0.0` and `::` every
interface), `port` 0 asks the server to allocate one; the reply carries
the bound port. `cancel_tcpip_forward` with the same `addr` and the bound
`port` closes the listener. A `forwarded_tcp` open names the forward by
`bind_addr` (as requested) and `bind_port` (as bound); the client connects
to the destination it configured for that forward or rejects the open.
`orig_host`/`orig_port` are informational.

Policy, the server's `[forwarding]` table (section 9): `allow_local`
permits `direct_tcp` (the wire cannot tell `-L` from `-D`, as sshd cannot;
both are `direct_tcp`), `allow_remote` permits `tcpip_forward`,
`gateway_ports` lets a remote forward bind other than loopback (off: the
requested address is replaced by loopback, as sshd's GatewayPorts no).
Refusals: `open_err` code 2 for a disallowed or failed `direct_tcp`,
`global_reply` false for a disallowed or failed `tcpip_forward`. Unknown
global kinds are answered false. The forwards run in the session role as
the user, so an outbound connect carries the user's authority; that role
is not sandboxed and may connect anywhere the user may. Unix socket
forwarding (streamlocal) is not implemented. Reference: `forward`.
Vector: `direct_tcp_params{"localhost", 80}` encodes as
`a200696c6f63616c686f7374011850`.

## 6. File mode

File mode is a request/reply protocol on a `file` channel (opened by the
client with empty `params`), designed from SFTP v3/v6, 9P2000.L and rsync
(PLAN section 3.4, research/06). The channel's bytes, in each direction,
are a sequence of frames:

```
frame = u32be length || CBOR      ; length <= MaxFrame = 256 KiB + 4096
```

```cddl
request = {0: id, 1: op, ? 2: params}            ; client to server
reply   = {0: id, 1: code, ? 2: msg, ? 3: result} ; server to client

id     = uint .size 4        ; chosen by the client, matched by the reply
op     = tstr                ; one of the operation names below
code   = uint .size 4        ; 0 = ok; otherwise an error code (below)
msg    = tstr                ; optional UTF-8 detail of an error
params = {* uint => any}     ; per op, below
result = {* uint => any}     ; per op, below
```

The server processes requests in the order received and may reply in any
order; a client matches replies by `id` and may keep any number of
requests outstanding (the Go client keeps 64 per transfer). Exactly one
reply per request, except `tree`, which streams several replies with the
same `id`, the last with `end_of_list`. The first frame the server sends,
before any request, is the hello: a `reply` with `id` 0, `code` 0 and
`result`:

```cddl
hello = {0: version: uint, 1: max_read: uint, 2: max_write: uint,
         3: max_handles: uint, 4: ops: [* tstr], 5: attrs: [* uint],
         ? 6: read_only: bool}
```

`version` is 1. A `read` of at most `max_read` bytes is complete unless it
reaches the end of the file; a `write` of at most `max_write` bytes is
complete; larger requests are `invalid_parameter`. `ops` lists the
operations this server performs (its allow and deny lists and read-only
mode applied); `attrs` the attribute keys it can provide. Defaults: 256 KiB,
256 KiB, 1024 handles.

### 6.1 Handles and names

A handle is a `uint .size 4` naming an open file or directory on the
server. Handle 0 is the permitted root directory and is open on every
channel; it cannot be closed. `walk` and `openat` create handles: the
client may name the id it wants (`handle` in the params; 0 and an id in use
are `invalid_parameter`), so an `openat` and the `read`s on its handle can
travel in one record, or omit it and let the server choose. `close` frees
one. Up to `max_handles` may be open.

Every operation that names a file names a **directory handle plus one
component**: `name` is a non-empty UTF-8 string of at most 255 bytes that
is not `.` or `..` and contains neither `/` nor NUL; anything else is
`invalid_filename`. `walk` takes a list of at most 16 such components.
Symlink targets (`symlinkat`, `readlinkat`) are content, not names: any
string of at most 4096 bytes without NUL. The server never interprets a
path string, never resolves `~`, and has no notion of a current
directory; it resolves each component relative to the directory handle
with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` on Linux,
`O_RESOLVE_BENEATH` on FreeBSD, and `O_NOFOLLOW` elsewhere, so a symlink
whose target lies outside the root fails (`permission_denied` where the
lookup is constrained, `link_loop` where symlinks are never followed), and
one whose target lies inside the root is followed only on Linux and
FreeBSD. `stat` is `lstat`: a symlink reports itself. Only regular files
and directories can be opened (`op_unsupported` otherwise).

### 6.2 Attributes

```cddl
attrs = {1: type, ? 2: size: uint, ? 3: alloc: uint, ? 4: owner: tstr,
         ? 5: group: tstr, ? 6: mode: uint, ? 7: atime: time, ? 8: mtime: time,
         ? 9: ctime: time, ? 10: btime: time, ? 11: nlink: uint}
type  = 1 regular / 2 directory / 3 symlink / 4 special / 5 unknown
      / 6 socket / 7 char_device / 8 block_device / 9 fifo
time  = [sec: int, nsec: uint]
want  = uint .size 4         ; bit (1 << key) asks for that key
```

`type` is always present; every other key only when the request's `want`
bit asked for it and the server has it (Linux has no `btime`). `mode` is
the permission, setuid, setgid and sticky bits (0o7777). `alloc` is the
allocation in bytes. `owner` and `group` are names, falling back to the
decimal id. `size` and `mode` are the whole word of their kind on the
server; the Go server never sends numeric ids.

### 6.3 Operations

Params and results, with `W` marking the operations the `writes` flag
covers (refused with `write_protect` in read-only mode and absent from a
read-only hello's `ops`; `openat` with any of `write`, `append`, `create`
or `truncate` is refused the same way):

```cddl
walk       = {0: dir: handle, 1: names: [0*16 tstr], ? 2: handle}  => {0: handle}
openat     = {0: dir, 1: name, 2: access, ? 3: mode: uint, ? 4: handle} => {0: handle}
read       = {0: handle, 1: offset: uint .size 8, 2: len: uint .size 4} => {0: data: bstr, ? 1: eof: bool}
write    W = {0: handle, 1: offset: uint .size 8, 2: data: bstr}   => {}
close      = {0: handle}                                           => {}
stat       = {0: dir, 1: name, 2: want}                            => {0: attrs}
fstat      = {0: handle, ? 1: want}                                => {0: attrs}
fsetstat W = {0: handle, 1: attrs}                                 => {}   ; mode, atime, mtime only
readdir    = {0: handle, 1: want, ? 2: budget: uint}               => {0: entries: [* entry], ? 1: end_of_list: bool}
mkdirat  W = {0: dir, 1: name, ? 2: mode: uint}                    => {}
unlinkat W = {0: dir, 1: name, ? 2: flags: uint}                   => {}   ; flags 1 = remove a directory
renameat W = {0: olddir, 1: oldname, 2: newdir, 3: newname}        => {}   ; rename(2): atomic replace
linkat   W = {0: olddir, 1: oldname, 2: newdir, 3: newname}        => {}   ; hard link, no symlink following
symlinkat W= {0: dir, 1: name, 2: target: tstr}                    => {}
readlinkat = {0: dir, 1: name}                                     => {0: target: tstr}
fsync    W = {0: handle}                                           => {}
statvfs    = {0: handle}                                           => {0: bsize, 1: frsize, 2: blocks, 3: bfree, 4: bavail, 5: files, 6: ffree, 7: favail, 8: namemax}
copy_data W= {0: src: handle, 1: srcoff: uint, 2: len: uint, 3: dst: handle, 4: dstoff: uint} => {0: n: uint}
tree       = {0: dir, 1: depth: uint, 2: want, ? 3: budget: uint}  => stream of {0: entries: [* entry], ? 1: end_of_list: bool}

entry  = {? 0: name: tstr, ? 1: components: [+ tstr], 2: attrs}   ; readdir fills name, tree fills components
access = uint .size 4   ; 1 read, 2 write, 4 append, 8 create, 16 truncate, 32 excl, 64 directory, 128 nofollow
```

`walk` opens a directory handle for the components, each resolved beneath
the previous (a missing component is `no_such_path`); an empty list
duplicates `dir`. `openat` maps `access` onto `O_RDONLY`/`O_WRONLY`/
`O_RDWR` plus the matching open flags; `mode` (default 0o666 before the
umask) applies when creating. A `write` on an `append` handle ignores
`offset`. `read` sets `eof` when the read reached the end of the file (the
data may then be short or empty). `readdir` returns the next page of the
handle's directory, entries with the attributes `want` names, until the
encoded page reaches `budget` bytes (default 64 KiB, at most 1 MiB; at
least one entry per page); the handle keeps the position, so the client
calls again until `end_of_list`. `tree` lists the subtree under `dir` to
`depth` levels (0 and values above 64 mean 64), parents before children,
each entry's `components` relative to `dir`, paged like `readdir` and
streamed as several replies; symlinks are listed and not followed, a
subdirectory that cannot be opened is listed without its children.
`copy_data` copies `len` bytes (0: to the end of `src`) on the server, with
`copy_file_range` on Linux and a read/write loop elsewhere; overlapping
ranges in one file and an `append` destination are `invalid_parameter`.
`fsetstat` sets `mode`, `atime` and `mtime` from the given keys; any other
key is `invalid_parameter`. `unlinkat` without the flag removes a
non-directory, with it an empty directory.

### 6.4 Error codes

The SFTP v6 list, keeping its numbers (6 and 7, client-local there, are
unassigned), plus two:

```
0 ok  1 eof  2 no_such_file  3 permission_denied  4 failure  5 bad_message
8 op_unsupported  9 invalid_handle  10 no_such_path  11 file_already_exists
12 write_protect  13 no_media  14 no_space  15 quota_exceeded  16 unknown_principal
17 lock_conflict  18 dir_not_empty  19 not_a_directory  20 invalid_filename
21 link_loop  22 cannot_delete  23 invalid_parameter  24 file_is_a_directory
25 byte_range_lock_conflict  26 byte_range_lock_refused  27 delete_pending
28 file_corrupt  29 owner_invalid  30 group_invalid  31 no_matching_byte_range_lock
32 too_many_handles  33 op_denied
```

OS errors map by errno (`ENOENT` no_such_file, `EEXIST` file_already_exists,
`ENOTEMPTY` dir_not_empty, `ENOTDIR`, `EISDIR`, `ELOOP`/`EMLINK` link_loop,
`ENOSPC`, `EDQUOT`, `EROFS` write_protect, `EACCES`/`EPERM`
permission_denied, `EINVAL` invalid_parameter, `ENAMETOOLONG`
invalid_filename, else failure), with the errno text as `msg`. An unknown
`op` is `op_unsupported`; undecodable `params` are `bad_message`; an
operation on the server's deny list or off its allow list is `op_denied`.
A frame the server cannot decode, or a reply to an unknown `id` at the
client, is a protocol violation: the side that sees it closes the channel.

### 6.5 Transfers (client behaviour)

The Go client's `Get` and `Put` keep 64 requests in flight (research/06,
sftp's default), 64 KiB each, write to `<name>.noisesh-part` and rename it
over the target when the data is complete, set the target's mode and mtime
from the source (`fsetstat` on put, the local calls on get), skip a target
whose size and mtime already equal the source's, and resume a part file
whose mtime equals the source's from its size; an interrupted transfer
stamps the part with the source mtime for that purpose. `GetTree` issues
one `tree` and then transfers 16 files at a time; `PutTree` walks the local
tree. Reference: `filemode`; vectors in `filemode/testdata/vectors.json`.
The empty success reply `{0: 12, 1: 0}` encodes as `00000005a2000c0100`.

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
| File mode | `filemode/testdata/vectors.json` | hello, walk, openat, read, write, stat and readdir replies, tree page, renameat, symlinkat, copy_data, an error and the empty reply, as whole frames with their length prefix (section 6) |

Regenerate with `go test ./keyfile ./noise ./filemode -update`.

## 9. Client and server files

All TOML, strictly decoded (unknown keys are errors). Keys are base64
(standard alphabet, padded) of the raw public key bytes; `scheme` is the
canonical hpqc name. Reference: `config`.

`~/.noisesh/known_hosts.toml`, the client's pinned host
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

`authorized.toml`, the public key files whose keys may log in as one
account. Each entry names a key file in hpqc PEM, as `noisesh-keygen key
new` writes `<key>.pub`; a relative path is relative to the directory of
`authorized.toml`. Keys are files, not inline, because a post-quantum
public key is too big to paste. Each key file passes the same strict-modes
check as `authorized.toml`; one that is missing or fails it is skipped.

```toml
[[key]]
file    = "keys/laptop.pub"
comment = "laptop"  # optional
```

Which file decides for the account `<user>` depends on how the server
runs. A privileged `noiseshd` reads, in this order and the first one that
exists wins: the operator's `/etc/noisesh/authorized.d/<user>.toml`, else
the user's own `<home>/.noisesh/authorized.toml` (the server cannot
see the user's environment and honours nothing else). An unprivileged
`noiseshd` serves only the account it runs as and reads that account's
`$NOISESH_HOME/authorized.toml` (default `~/.noisesh`). In every case
the file is read with sshd's strict modes: the file and the directory
holding it must be owned by the account or by root and be neither group
nor world writable, and the file must be a regular file; otherwise the
file is ignored and the login refused. `<user>` must be a plain file name
(no path separator, not starting with a dot) or it is treated as an
unknown account. Reference: `conn.UserAuthorizer`, `conn.StrictModes`.

`noiseshd.toml`'s `[file]` table confines file mode (section 6):

```toml
[file]
root      = "~"            # "~" (the account's home, default), "~/<dir>", or an absolute path shared by all
read_only = false          # refuse every writing operation (write_protect)
allow     = []             # when set, the only operations served (op names of section 6.3)
deny      = []             # operations refused first (op_denied)
```

The session role opens the root as the user when a file channel is opened
and hands the descriptor to the file server; a root that cannot be opened
refuses the channel (`open_err` code 2). Reference: `config.File`,
`privsep.Session`.

Its `[forwarding]` table is sshd's AllowTcpForwarding and GatewayPorts
(section 5.2); absent keys take these defaults:

```toml
[forwarding]
allow_local   = true       # direct_tcp: the client's -L and -D
allow_remote  = true       # tcpip_forward: the client's -R
gateway_ports = false      # remote forwards bind loopback only
```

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
$XDG_RUNTIME_DIR/noisesh/master-<hex(BLAKE2b-128("noisesh-master-v2" || 0x00 || address || 0x00 || user || 0x00 || protocol_string || 0x00))>
```

with mode 0600, where `address` is the dialed `host:port`, `user` the
remote account and `protocol_string` the canonical string of section 1.
A later invocation of the same tuple connects and the exchange is records
`u16be length || CBOR` of `{0: kind, 1: body}`:

```cddl
request = {0: command: tstr, ? 1: [* env], ? 2: pty}   ; kind 1, client to master, once, with fds 0, 1, 2 as SCM_RIGHTS on the same sendmsg
winch   = {0: cols, 1: rows, ? 2: xpixels, ? 3: ypixels} ; kind 2, client to master, any number
accepted = {}                                           ; kind 5, master to client, first, once it has counted the connection
exit    = {0: code: uint, ? 1: error: tstr}             ; kind 3, master to client, once; ends the exchange
```

The master sends `accepted` before reading anything: from then on it
runs the request to its end and does not exit before it has. A thin
client whose connection ends before `accepted` (a master on its way out
hangs up on connections it has not counted, and the kernel resets those
still in its listen backlog) knows nothing ran, and connects directly;
after `accepted` a lost connection is an error, as the command may have
run. The master decides to exit and stops counting connections in one
critical section, so no connection is both counted and cut off. The
hand-over is model-checked: `models/tla_plus/master`.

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
the listener specs) before serving; the transport's first message is its
`sandbox_status` (section 11.5); the broker then answers `authorize{user, scheme,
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
flag        = 0 open / 1 data / 2 fin / 3 reset / 4 open_request / 5 open_reply
```

where `open` announces a stream the client opened (its id is the real
transport stream id and the session's per-stream keys, section 3, match),
`data` carries bytes, `fin` is the sender's half-close and `reset` ends
the stream both ways. The control stream (id 0) is implicit. A
server-initiated stream (a `forwarded_tcp` open, section 5.2) is carried
as `open_request` from the session, whose `stream_id` is a request token,
answered by the transport, once it has opened the real stream, with
`open_reply` under the same token carrying the real stream id as an
8-byte payload (empty on failure); from then on both ends know the stream
under its real id. The session reconstructs the multiplexer over this
relay.

### 11.3 Authorized keys

A privileged `noiseshd` serves every account and reads, first match wins,
`/etc/noisesh/authorized.d/<user>.toml` (the operator's) else
`<home>/.noisesh/authorized.toml` (the user's own;
the server cannot see the user's environment and honours nothing else). An
unprivileged `noiseshd` serves only the account it runs as and reads that
account's `$NOISESH_HOME/authorized.toml` (section 9). Every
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

Section 11.5 specifies how each role reports what it achieved and when
the broker refuses to run.

The session role is not sandboxed: it runs the user's own programs with the
user's authority.

### 11.5 Sandbox reports and policy

Each sandboxed role (key, transport) verifies its own confinement after
restricting itself and reports it once to the broker, right after start
and before it serves anything, as `sandbox_status{role, mechanism, mode,
reason, partial}` with `mode` one of `full`, `partial`, `none`. The
transport sends it as its first message on the broker socket, which
permits `sandbox_status` once and grants `authorize` only after the broker
accepted the report; it starts accepting connections only after sending
it. The key has a separate broker socket that carries this one message and
is then closed.

The report is verified, not inferred from the restriction call returning:

| OS | mechanism | `full` means | otherwise |
|---|---|---|---|
| FreeBSD | `capsicum` | `cap_getmode` returns 1 and opening `/` is refused | `partial`, code `quic`, when a datagram listener keeps the transport out of capability mode |
| Linux | `landlock` | `PR_GET_NO_NEW_PRIVS` is 1, the kernel reports a Landlock ABI ≥ 1 and opening `/` is refused | `partial`, code `no-landlock`, with no_new_privs and `RLIMIT_FSIZE=0` only |
| OpenBSD | `pledge` | `pledge("stdio")` succeeded; a pledge cannot be queried, and a probe open would abort the process | — |
| other | `none` | — | `none` |

`NOISESH_NO_SANDBOX=1` makes every role report `none`.

The broker logs each report at Info (Warn when less than full) and holds
it to the server config's policy:

```toml
sandbox = "required"                        # default; or "best-effort"
sandbox_allow_partial = ["transport-quic"]  # "<role>-<code>" acknowledgements
```

Under `required` the broker exits with an error, before serving any
client, when a role reports `none`, or `partial` without its
`<role>-<code>` in `sandbox_allow_partial`; `NOISESH_NO_SANDBOX=1` and
`--no-privsep` are startup errors. An unknown acknowledgement is a startup
error. Under `best-effort` every report is logged and the server runs. On
FreeBSD a QUIC listener therefore needs `sandbox_allow_partial =
["transport-quic"]` (and, recommended, a jail around the daemon); on a
platform without a mechanism (macOS) the server needs `sandbox =
"best-effort"`. From outside, FreeBSD's `procstat -s <pid>` shows `C` in
the FLAGS column for a process in capability mode.

## 12. Agent protocol

`noisesh-agent` holds decrypted identity keys and performs a handshake's
static key operations so `noisesh` never reads the private key (PLAN
section 5, 5.1, D4). It is local to one machine and one user, not part of
the network protocol, but specified so every implementation's client and
agent interoperate. The socket is `$XDG_RUNTIME_DIR/noisesh/agent.sock` (without XDG_RUNTIME_DIR, `$TMPDIR/noisesh-<uid>/agent.sock`, a private directory)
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
## 13. Pigeonhole transport (experimental)

The `pigeonhole` transport (phase 4c) carries connections over Katzenpost
Pigeonhole streams, reached through a local kpclientd. It is optional and
experimental: it is compiled only with `-tags pigeonhole`, and a default
build that meets `transport = "pigeonhole"` in a config fails, naming the
tag. Everything above the transport is unchanged: the handshake, records
and frames are those of sections 2 to 6, and a `Conn` is a byte stream
(PLAN D9). Clients reach a server with Contact Vouchers, one per client,
minted by the operator; what the transport defines follows.

**Daemon protocol.** The transport reaches kpclientd through the
`thinclient` package (phase 4d), which speaks the daemon's thin-client
wire protocol: 4-byte big-endian length-prefixed CBOR maps, `Request`
from the client and `Response` from the daemon, string keys as in the
upstream Go struct tags; the handshake is the daemon's
`ConnectionStatusEvent` (with the Pigeonhole geometry) and
`NewPKIDocumentEvent`, then the client's `SessionToken` and its reply.
The protocol is pinned to katzenpost v0.0.113 (`client/thin/
thin_messages.go`, `thin_events.go`, `thin.go`, `pigeonhole.go`,
`voucher.go`; unchanged at upstream main 83e9abf); it is pre-1.0 and
unversioned on the wire, so the pin moves only with a tested daemon
release. Of it the transport uses `NewKeypair`, `EncryptWrite` (an empty
plaintext is a tombstone), `EncryptRead` and
`StartResendingEncryptedMessage` (reads with
`no_retry_on_box_id_not_found`, so polling is the transport's),
`CancelResendingEncryptedMessage` when a caller gives up, and the four
Contact Voucher requests `VoucherMint`, `VoucherDeriveStream`,
`VoucherInduct` and `VoucherOpen`, which the daemon serves from
hpqc/voucher without mixnet traffic (upstream `client/voucher.go`; the
same four the Rust thin client sends for hushphone). Capabilities and
indices travel in hpqc's binary form. Encodings are checked against the
upstream thin_client test vectors (`thinclient/testdata`).

**Vouchers.** A voucher is hpqc/voucher's 32-byte Contact Voucher token.
Its text form, the *voucher code*, is standard base64 with padding (44
characters), shown in groups of eight; whitespace is ignored when it is
read; next to it both sides can show four *check digits*, SHAKE256 of the
voucher, first four bytes big-endian, mod 10000. These are the encodings
of hushphone and pigeonhole_protocols' katzenqt1 (`engine/core.rs`
`voucher_code`, hushphone `src/bridge.rs` `group_code`, `src/sound.rs`
`check`), so a code looks and checks the same across Katzenpost
applications. The handshake is upstream's (pigeonservice
`voucher_router/handshake.go`: `Mint`, `Pending.Await`, `Induct`), with
noiseshd as the joiner and noisesh as the inductor; this is the path the
Pigeonhole services spec describes as a service minting a voucher and
offering it to a client, with no voucher router or directory:

1. *Mint* (operator, `noiseshd pigeonhole voucher new --name NAME`):
   noiseshd creates its stream S, `VoucherMint(S.write, "noiseshd")`,
   writes the payload to box 0 of the voucher's rendezvous stream, and
   saves the pending voucher (its secret key, S, the rendezvous write
   capability) under NAME. The code goes to stdout.
2. *Hand-over*: the operator gives the code to that one user over a
   channel both trust; the user puts it in the file their `[[host]]`
   names in `voucher_file`.
3. *Redeem* (noisesh, on its first dial of the host):
   `VoucherDeriveStream(voucher)`, read box 0, create its stream C,
   `VoucherInduct(voucher, box 0, WhoReply)` where WhoReply is
   upstream's one-member reply
   `{"please_adds": [{"display_name": "noisesh", "read_cap": C.read}]}`,
   write the sealed reply from box 1 on, read box 1 back, tombstone box 0.
   The reply is framed as hpqc/voucher prescribes for the payload's
   form: the compact form (the daemon's default) in pieces of one box
   less a byte, each behind `C`, the last behind `F`; the long form
   unframed in box 1. Box 1 is write-once: a write over another
   inductor's reply is a silent no-op, so the read-back decides who holds
   the voucher, and the loser fails with "voucher already used".
4. *Accept* (noiseshd): reading the reply from box 1 on,
   `VoucherOpen(secret key, reply, S.write)` yields the WhoReply and S
   moved by the salt the reply carried; noiseshd tombstones box 0,
   deletes the pending voucher and keeps a *link* under NAME.

A link is two streams: the client writes C and reads S', noiseshd writes
S' and reads C. Neither stream's capability ever appears in a box
anyone else can read: C's read capability is sealed to the voucher's key,
and S' is S moved by a salt sealed the same way.

**Connections over a link.** Connections run over a link one after
another; each box is

```
u32be conn || u16be length || data || zero padding
```

to the network's box size (`MaxPlaintextPayloadLength`, about 1.5 kB on
the current mixnet). `conn` is the connection number: the client takes
one more than the last each time it dials, and writes only under it; a
reader skips boxes numbered below its connection, which is how a new
connection starts clean whatever the last one left unread, and noiseshd
takes a box numbered above the last as the first of a new connection
(ending the old one with EOF). One connection at a time per link: a
second dial while one is open fails at once ("another noisesh is using
this link"); a user who wants several at once asks for several vouchers.
`Caps().RecordSizeHint` is the box size minus 6, so a full Noise record
fills a box; larger Noise messages (Classic McEliece handshakes) span as
many boxes as they need. `Caps().RTTHint` is 30 s. `Listener.Accept`
returns the next connection a client starts on any of the listener's
links; `RemoteAddr` is `pigeonhole:NAME` on the server and
`pigeonhole:<label>` on the client.

**State.** The transport persists, in its `state_dir` (one `0600` CBOR
file per record, written beside and renamed; directories `0700`):
`voucher/<listener>/<name>` for each pending voucher, `link/<listener>/
<name>` (server) or `link/<label>` (client) for each link (its
capabilities, next indices and last connection number, saved after every
box), and `revoked/<listener>/<name>` markers. A link therefore survives
restarts of either side: the client redials with the next number, and a
voucher redeemed while noiseshd was down is accepted when it starts.
The voucher commands work on `state_dir` directly; a running listener
rescans it every poll interval (5 s).

**Operator commands.**

```
noiseshd pigeonhole voucher new    --name NAME [--listener LABEL]   # code on stdout, check digits on stderr
noiseshd pigeonhole voucher list               [--listener LABEL]   # pending (with check digits) and linked
noiseshd pigeonhole voucher revoke --name NAME [--listener LABEL]
```

`new` and `revoke` of a pending voucher make one mixnet write each.
Revoking a pending voucher tombstones its box 0, so it can no longer be
redeemed; revoking a link deletes it, and a running listener drops it and
closes its connection. At startup noiseshd prints, per pigeonhole
listener, how many vouchers are pending and how many links it holds. It
prints no address: a listener's `pigeonhole:<label>` is not a capability,
and clients reach it only with vouchers.

**Config.** A `[[host]]` or `[[listener]]` with `transport = "pigeonhole"`
names the kpclientd socket and the state directory; a listener's `listen`
is its label (default `default`), a host's `address` the label of its
link; a host adds `voucher_file` (read on the first dial only; `~/` is
expanded; the code never goes on a command line):

```toml
[[host]]
name         = "hidden"
address      = "pigeonhole:hidden"     # the link's label, any name
transport    = "pigeonhole"
daemon       = "/var/run/kpclientd.sock"
state_dir    = "/home/d/.local/state/noisesh/pigeonhole"   # absolute
voucher_file = "~/.noisesh/hidden.voucher"          # the code the operator sent

[[listener]]
transport = "pigeonhole"
listen    = "main"
protocol  = "/etc/noisesh/pq-default.toml"
daemon    = "/var/run/kpclientd.sock"
state_dir = "/var/db/noisesh/pigeonhole"
```

The host key is pinned under the host's address like any other
(known_hosts, section 7), so the first connection over a voucher is
trust on first use unless the operator also hands over the key.

**Threat model.** Noise static keys still decide who may log in (section
3); the voucher decides only who gets a link.

- A voucher before use is a bearer token: whoever redeems it first gets
  the link (and, without an authorized key, nothing more), and the
  intended user's redemption then fails, so they know. The code is a
  secret; hand it to one user over a trusted channel and compare the
  check digits.
- A voucher after use is worthless: box 0 is a tombstone, the reply is
  sealed to noiseshd's key, and the link's streams were moved by a salt
  only the two ends know.
- A holder of a voucher, used or not, can read box 0 (the payload: S
  before the salt moved it, the voucher's public key, the display name
  "noiseshd") and can write junk into the voucher stream; before use,
  junk in box 1 spoils that voucher (noiseshd cannot open it and leaves
  it pending for the operator to revoke). They learn nothing of other
  clients' links: no capability of any link appears where they can read
  it, which `TestSecondClientCannotTouchFirst` checks. (The rendezvous
  design this replaced carried the rendezvous stream's write capability
  in the listener's address, from which every client could read the
  others' connect boxes and write into the stream another client read.)
- noiseshd learns of a client only that a voucher it minted was redeemed
  (the display name is the fixed "noisesh"), and when it dials.
- Revocation is by the operator; a user cannot revoke a link from their
  side, but can stop dialing and delete their state.
- Replicas keep a box one to two weeks: a voucher not redeemed in about a
  week may expire unread, and a link idle that long with unread boxes may
  stall (an open problem, see the PR).

Under privilege separation the transport role opens the listener itself
before its sandbox (there is no socket to inherit); the broker spawns it
with the entry's `daemon` and `state_dir`, and the connection is relayed
to the session as a bare stream (section 11.2). Reference:
`transport/pigeonhole`, `thinclient`, `cmd/noiseshd/pigeonhole.go`.
