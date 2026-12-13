# noisesh: plan

Status: draft for discussion, 2026-12-08. Designer: you. Implementer: Claude.
Research behind this plan is in `research/01` through `research/07`. All
nine design decisions (D1 to D9) were resolved on 2026-12-08; section 12
records them.

## 1. One sentence

noisesh is a remote shell and file transfer suite whose only security layer is
a Noise or PQ Noise handshake instantiated from hpqc primitives named in a
config file, carried over any transport, QUIC/UDP by default, with sshd-style
privilege separation on the server and drop-in `ssh` flag compatibility for
rsync and git.

## 2. What we take from the research, in one paragraph each

**hpqc** already gives us everything the agility story needs: `kem.Scheme`,
`nike.Scheme`, `sign.Scheme` with `Name()`, and case-insensitive `ByName`
registries. The KEM combiner is N-ary and is the Giacon-Heuer-Poettering
split-PRF, so `MLKEM768-X25519-HQC` style three-leg KEMs exist today. The NIKE
hybrid is exactly two legs and concatenates secrets without hashing; it is the
one piece we should generalise, but nothing in noisesh v1 blocks on it.
**nyquist** (katzenpost fork) wraps any hpqc KEM into `pqXX`, `pqIK`, and
friends, and any hpqc NIKE into classical patterns, so "pick a handshake by
string" is a thin layer over code that exists.

**sshd privsep** carves by code layer: an unprivileged pre-auth process that
does all network parsing and the whole key exchange, and a root monitor that
signs with the host key, looks up users, decides authentication and allocates
PTYs, talking over a socketpair with a typed, length-bounded protocol and a
state machine of permitted requests. Its known weaknesses are instructive: the
monitor is root and unsandboxed and runs the same parser code as the child; it
signs KEX hashes it cannot verify (a one-shot signing oracle); the post-auth
child is a fork of the monitor and inherits its address space. OpenSSH 10.0
split pre-auth into its own binary for disjoint address spaces, and that is
the direction they want to keep going.

**The Agoric paper** says carve by authority, not by layer: each process is
born with exactly the references it needs (file descriptors, not names), the
trusted spawner does nothing but parse config and hand out endowments, and
anything that resolves names on behalf of a less trusted process is a
`cp`-style design to avoid. The `cp` vs `cat` example is the whole lesson.

**Channels and multiplexing.** RFC 4254 channels with per-channel credit
windows are still the right shape for one encrypted stream. The hard parts are
half-close (EOF per direction, plus OpenSSH's `eow@openssh.com` to say "I will
read no more"), exit status propagation, and stderr as extended data.
ControlMaster is a thin client plus a resident process over a unix socket with
SCM_RIGHTS fd passing; its pitfalls are stale sockets, path length, one master
per tuple, and shared fate. All of those vanish if the resident process is
designed in from the start.

**rsync and git compatibility** is a short, precise list: accept
`-l user`, `-p port`, `-4`, `-6`, `-o k=v`, `-i`, `-T`, `-q`, `-v`, `-G`;
join every argv element after the host with single spaces into one exec
string; never allocate a PTY when a command is given; write zero bytes to
stdout except the remote program's output; return the remote exit status or
255; implement `-G` (print config, exit 0, no network) or git downgrades us to
its `simple` variant and refuses ports; honour `-o SendEnv=GIT_PROTOCOL` by
sending an env request. rsync appends `-l user` itself; git passes `user@host`.

**mosh** gives roaming, predictive local echo, and flood resistance. With
QUIC, roaming comes from connection migration (quic-go supports client-side
migration since v0.51, explicitly via `AddPath`/`Probe`/`Switch`). Predictive
echo works over a reliable framed stream if the client runs a terminal
emulator model and the server emits an "echo-ack" marker 50 ms after a
keystroke reaches the PTY. Flood resistance does not come for free and needs
server-side output pacing or a later opt-in screen-diff mode.

**Keys on disk**: Argon2id (RFC 9106 second parameter set as default,
parameters stored in the header, capped on decrypt) plus XChaCha20-Poly1305,
deterministic CBOR wrapped in PEM, with scheme name and public key in the
clear and bound as associated data.

## 3. Architecture: the layer cake

```
 +----------------------------------------------------------+
 |  applications: shell/exec/pty, file transfer, tcp fwd    |
 +----------------------------------------------------------+
 |  channels: CBOR frames, credit flow control, half-close  |
 +----------------------------------------------------------+
 |  Noise transport phase: AEAD records over one stream     |
 |  Noise handshake: XX/IK (NIKE) or pqXX/pqIK (KEM)        |
 +----------------------------------------------------------+
 |  transport plugin: one reliable ordered byte stream      |
 |  default: QUIC/UDP (throwaway TLS 1.3, one stream)       |
 |  later: TCP, SOCKS, Reticulum, Katzenpost pigeonhole     |
 +----------------------------------------------------------+
```

### 3.1 Transport layer

The transport contract is deliberately minimal: a transport delivers one
reliable, ordered, bidirectional byte stream between an initiator and a
responder, plus `Close`. That is what SOCKS, TCP, a mixnet channel and
Reticulum can all provide, so every transport plugin is possible.

D1 resolved 2026-12-08: **multistream**. Where the transport multiplexes
natively (QUIC), each channel is its own transport stream with its own Noise
cipher state; where it does not (`tcp`, `socks`), channels are multiplexed
in band inside one Noise stream. The channel layer is written against one
`Mux` interface and does not know which it is on (section 3.3). The transport
`Conn` therefore gains an optional capability:

```go
// Implemented by transports with native streams (quic). Checked by type assertion.
type Multiplexed interface {
    OpenStream(ctx context.Context) (Stream, error)
    AcceptStream(ctx context.Context) (Stream, error)
}
type Stream interface { io.ReadWriteCloser; CloseWrite() error; ID() uint64 }
```

Cost: Noise protocol overhead only. After the handshake each stream does
symmetric encrypt, decrypt and rekey; fast and cheap. Details in `docs/`.

QUIC specifics: ephemeral self-signed certificate per server start, private
ALPN string, client skips verification. QUIC is a UDP multiplexer with
roaming, nothing more. We bind the inner handshake to the outer connection by
feeding a TLS exporter value (when the transport offers one) into the Noise
prologue, so a relay cannot splice two connections together.

MVP scope (revised 2026-12-08): the transport is a Go interface with three
in-process implementations and nothing else: `quic`, `tcp`, `socks`.

- `quic`: QUIC over UDP with a throwaway self-signed certificate. For people
  who connect directly over the internet, and for anyone on a VPN that is a
  network interface, such as kernel WireGuard on Linux and FreeBSD: UDP
  passes through `wg0` like any other packet, so noisesh simply dials the
  peer's tunnel address and never touches WireGuard itself. Default.
- `tcp`: plain TCP dial and listen, for networks where UDP is blocked.
- `socks`: for Tor and any SOCKS5 proxy. Client dials through the proxy to a
  destination such as `xyz.onion:port`; server side is the `tcp` listener on
  loopback or a unix socket that tord forwards onion streams into.

`tcp` and `socks` share the stream code; `Binding()` is nil for both.

```toml
# client
[[host]]
name      = "hidden"
address   = "abc...xyz.onion:7447"
transport = "socks"
proxy     = "socks5://127.0.0.1:9050"

# server
[[listener]]
transport = "tcp"
listen    = "unix:/var/run/noisesh/onion.sock"   # or "tcp:127.0.0.1:7447"
protocol  = "pq-default"
```

No out-of-process plugins and no registry beyond a map from the transport
string to a constructor. The interface is the modular part; its shape is
chosen so that a later out-of-process adapter (a separate program reached
over a unix socket, speaking CBOR control messages and handing back either a
file descriptor or a relayed byte stream) can implement it without changing
any caller. That adapter, and transports such as Reticulum and Katzenpost
pigeonhole channels, are post-MVP and are listed in section 10 as "later" so
the MVP interface is judged against them without implementing them. Having
two MVP transports with different shapes (a multiplexed UDP protocol with
channel binding, and a bare stream with none) is what keeps the interface
honest.

Interface (D9 resolved 2026-12-08): the transport `Conn` is a **stream**. A
transport that is message-oriented underneath (Katzenpost pigeonhole boxes,
Reticulum Channel frames) implements the stream itself, packing bytes into
its messages and unpacking them on the far side; that is the transport's
business and callers never see it. The one trace of message orientation that
crosses the interface is advisory: a record-size hint the Noise layer may use
to size records so that one record fills one box when that is worth doing.

```go
type Caps struct {
    RTTHint        time.Duration // ~1ms QUIC, seconds over Tor, ~30s pigeonhole; drives timers
    RecordSizeHint int           // preferred Noise record size on the wire; 0 = no preference
}
type Conn interface {
    io.ReadWriteCloser            // reliable, ordered byte stream
    SetDeadline(t time.Time) error // cancellation, as net.Conn does it
    Caps() Caps
    Binding() []byte              // channel-binding bytes for the Noise prologue, or nil
    RemoteAddr() string
}
type Dialer   interface { Dial(ctx context.Context, addr string) (Conn, error) }
type Listener interface { Accept(ctx context.Context) (Conn, error); Addr() string; Close() error }
```

Ordered and reliable are the contract, not capabilities, so Noise keeps its
implicit nonce counter. Handshake and idle timers derive from `RTTHint` (a
pqXX handshake over the mixnet is minutes, not seconds). Fields such as
`Persistent` (a connection that survives a restart) or `Rendezvous` (an
`Accept` that needs an out-of-band token) are added to `Caps` only when the
transport that needs them arrives; adding a struct field breaks nothing. The
transport survey that informed this is `research/05`; its case for a
message-oriented contract was considered and not taken, in favour of keeping
the stream abstraction at every layer and letting message transports hide
their framing.

`Binding()`: QUIC fills it from the TLS exporter; the stream transport
returns nil and the prologue omits it; Noise static-key authentication is
what actually authenticates the peer either way.

### 3.2 Security layer: Noise, instantiated from config

A **protocol instance** is fully determined by this TOML table:

```toml
[protocol]
name   = "pq-default"             # human label
kind   = "pqnoise"                # pqnoise | noise
kem    = "MLKEM768-X25519"        # hpqc kem/schemes name; required for pqnoise
nike   = "x25519"                 # hpqc nike/schemes name; required for noise
cipher = "ChaChaPoly"             # ChaChaPoly | AESGCM
hash   = "BLAKE2b"                # BLAKE2b | BLAKE2s | SHA256 | SHA512
```

**The handshake pattern is not a config field.** The config chooses a kind,
and code maps the kind to a pattern through two named constants,
`DefaultPQPattern = pqXX` and `DefaultClassicalPattern = XX`. XX is the one
pattern that matches our threat model: both sides authenticate, the server
first, and identities travel encrypted. Exposing IK, NK and the rest would be
a footgun with no use case, so users cannot select them. Inside the code the
protocol instance carries a `pattern.Pattern` value and every handshake
function is written against it, so changing or adding a pattern later is a
one-constant or one-table change rather than a refactor. This is the general
rule for the whole codebase: flexible in the API, fixed in the config, no
unnamed constants anywhere.

From the instance we derive a canonical protocol string in Noise's own
convention, for example `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b`, and
its hash goes into the Noise prologue. Two peers with different instances fail
the handshake deterministically and the client can print "protocol mismatch"
without any negotiation having happened.

Authentication is the Noise static key. There is no SSH userauth phase and no
signature scheme anywhere in the v1 protocol:

- The server's static key is its host identity (the `known_hosts` role).
- The client's static key is the user identity (the `authorized_keys` role).
- XX and pqXX reveal identities only inside the encrypted handshake; the
  client learns the host key on first contact (TOFU plus pinning).

Consequence for the agent: a Noise agent does DH (classical) or decapsulation
(PQ) against the static private key, not signing. nyquist will need a small
interface so the `ss` and `es`/`se` static operations can be delegated to an
external process. This is the one library change v1 definitely needs.

Rekeying: Noise `Rekey()` on both cipher states after a byte or time budget,
driven by an in-band `rekey` control frame, so long sessions do not depend on
nonce space alone.

### 3.3 Channels: the multiplexing layer

Channels are the noisesh equivalent of SSH channels and are in the MVP. One
Noise connection to a host carries any number of independent channels, so a
second shell, a file transfer and an rsync run all share the connection that
is already up (section 5 describes how later `noisesh` invocations find it).

The channel layer sits on a `Mux` interface with two implementations (D1):

- `nativemux`: the transport is `Multiplexed` (QUIC). Each channel is a
  transport stream with its own derived Noise keys; stream 0 is the control
  stream carrying open, close, requests and replies. Flow control and
  half-close are the transport's.
- `inbandmux`: the transport is a bare stream (`tcp`, `socks`). All
  traffic is a sequence of Noise records, each carrying a **batch** of CBOR
  frames, possibly from many channels, with credit-based flow control per
  channel per direction (2 MiB initial window, 32 KiB max frame payload, the
  OpenSSH numbers) and explicit `eof`/`eor` half-close frames.

Both produce the same channel objects and pass the same test suite. Frames
are CBOR (fxamacker/cbor, deterministic encoding, `keyasint` struct tags,
strict decode options with size limits). Frame kinds, modelled on RFC 4254
but simplified; on `nativemux` the `data`, `stderr`, `credit`, `eof` and
`eor` kinds are not used because the stream carries them:

```
open{ch, type, window, params}  open_ok{ch, peer_ch, window}  open_err{ch, code, msg}
data{ch, bytes}  stderr{ch, bytes}  credit{ch, n}
eof{ch}            # I will send no more
eor{ch}            # I will read no more (OpenSSH's eow, standard here)
close{ch}
request{ch, id, kind, params}  reply{ch, id, ok, params}
global{id, kind, params}  global_reply{id, ok, params}
rekey{}  ping{}  pong{}  echo_ack{ch, input_seq}
```

Channel types in v1: `session` (requests: `pty`, `env`, `shell`, `exec`,
`subsystem`, `winch`, `signal`, `exit_status`, `exit_signal`),
`file` (section 3.4), `direct_tcp` and `forwarded_tcp` (local and remote port
forwarding, `-L` and `-R`). There is no
`agent` channel type and never will be (D4).

### 3.3a Buffering: a stream API on the outside, batches on the wire

"Stream" means different things. The property we want for applications is
the simple one: a channel looks like a bidirectional byte stream, and callers
write whatever they have whenever they have it. The property we must never
offer the wire is one message per write. On a Reticulum LoRa path a packet is
425 bytes and a hop costs seconds; a keystroke per packet would be a waste of
the link, and on the mixnet it would be a 1549-byte padded box carrying one
byte. So buffering is enforced, and it is invisible to API users.

Mechanism, all inside the channel layer:

- Each channel exposes `io.Reader` and `io.Writer`. Writes never go to the
  transport directly; they append to the channel's outgoing frame queue.
- One **coalescer** per connection drains all channels' queues into Noise
  records. A record is flushed when it is full (`Caps().MaxMessageSize` minus
  the AEAD tag) or when a flush timer expires. The timer follows mosh's
  client send clock: a named fraction of the RTT (mosh uses half), clamped
  between a named floor and ceiling (mosh: 20 ms and 250 ms), plus a short
  collection delay after the first new byte (mosh: 8 ms). Mosh does not wait
  for carriage return; it sends every keystroke on this clock, and so do we.
  On QUIC this is a few milliseconds and interactive typing is unaffected; on
  Tor tens of milliseconds. Where we diverge from mosh is the ceiling: on
  LoRa or the mixnet it may be seconds, because a 425-byte packet or a
  1549-byte box costing seconds per hop is a cost mosh never had to weigh.
  The ceiling therefore comes from the transport's `RTTHint`, not from one
  global constant.
- Frames from different channels share a record, so a window credit, a
  keystroke and a chunk of file data can leave together.
- `Flush()` exists on the connection, not on channels, for the few places
  that know they are at a protocol boundary (end of handshake payload, exit
  status). Applications never call it.
- Inbound, the demuxer splits a record into frames and appends data to each
  channel's read buffer, so readers see a stream again.

This is what "mosh-like, send stuff eventually" means here: the client sends
when the coalescer decides, not when a key is pressed, and predictive local
echo (section 3.4, phase 5) keeps the terminal responsive in the meantime.
Primary use case: a long-lived tmux or zellij session over QUIC for
maintaining remote services; the same code path serves WireGuard users (still `quic`,
over the tunnel interface) and Tor users (`socks`, with larger
flush timers) with no other difference.

### 3.3b Concurrency model: staged, event driven

The pipeline is a Staged Event-Driven Architecture (Welsh, Culler, Brewer
2001): stages joined by bounded queues, each stage a goroutine running one
explicit state machine.

```
send:    channel writers -> coalescer -> noise encrypt -> transport WriteMessage
receive: transport ReadMessage -> noise decrypt -> demux -> channel readers
```

Rules:

- One goroutine per direction per connection for the Noise stage. The cipher
  state has a single nonce counter, so this stage is serial by nature; there
  is no per-stage thread pool to size.
- Queues between stages are shallow (one or a few records). Bytes in a queue
  are invisible to the channel credit windows, so deep queues defeat flow
  control and add latency. The coalescer is the only intentional buffer.
- Stage boundaries are process boundaries where authority requires it: on
  the server the transport stage runs in `noiseshd-transport`, everything
  from Noise upward runs in `noiseshd-session`, and the socketpair between
  them is just another queue. Section 4's authority carve and this
  concurrency carve are the same seam.
- Every stage is written as `(state, input message) -> (state, output
  messages)` with no hidden state, which is what the Lean port will want to
  reason about.

### 3.4 The two modes

**Shell mode** is the `session` channel above, plus the mosh-inspired
`echo_ack` marker so the client can predict echo (phase 5).

**File mode** is our own CBOR file protocol on a `file` channel. D2 resolved
2026-12-08: we do **not** implement SFTP. The design below comes from mining
SFTP v3, the v6 drafts, OpenSSH's extensions, Plan 9's 9P and rsync
(`research/06`).

The model is 9P's, not SFTP's. The server-side file process is handed a
directory file descriptor for the permitted root. Every operation names a
**directory handle plus one path component** (or a short component list for
`walk`), never a path string; a `/` inside a name is a protocol error. The
server resolves with `openat`, `openat2(RESOLVE_BENEATH)` on Linux, or
Capsicum's capability-relative lookup on FreeBSD. There is no `realpath` and no
`~` expansion, and the daemon never interprets a path string. The directory
descriptor is the design; chroot or a jail around the process is outer
containment that may be added on top, not a substitute for it.
rsync and git do not use file mode; they ride `exec` channels as over ssh.

Taken from SFTP nearly verbatim:

- Request id on every frame, replies in any order, unbounded outstanding
  requests. Explicit 64-bit offset on every read and write, no server file
  position: this is what makes 64-deep pipelining, out-of-order completion
  and trivial resume work.
- Opaque server-chosen handles, with the client allowed to pre-choose ids
  (9P fids) so `open` and the first `read` travel in one batch.
- Limits advertised in the hello frame, no extra round trip: max read, max
  write, max handles, supported operations and attribute keys. A read of at
  most the advertised size is guaranteed complete, so clients never handle
  short reads over a 3-second RTT.
- v6 attributes: type always present, 64-bit seconds plus nanoseconds for
  atime, mtime, ctime and birth time, owner and group as strings, link count,
  allocation size. As a CBOR map with absent keys meaning "not provided".
- v6 error codes (about thirty, distinguishing no-such-path, exists,
  not-empty, not-a-directory, is-a-directory, link-loop, no-space, quota,
  invalid-handle) plus an optional UTF-8 message.
- `copy_data(src, off, len, dst, off)` for server-side copies, `fsync`,
  `statvfs`, rename with POSIX replace semantics, `end_of_list` on directory
  pages, per-operation allow and deny lists and a read-only mode keyed by a
  writes flag on each operation.

Adapted:

- The `*at` family from 9P2000.L as the mutators: `openat`, `mkdirat`,
  `unlinkat`, `renameat(olddir, oldname, newdir, newname)`, `linkat`,
  `symlinkat(dir, name, target)`. Named CBOR keys, so the SFTP reversed
  symlink bug cannot recur.
- `readdir` returns names with the attributes the client asked for (a
  `want` mask), paged by byte budget rather than a fixed entry count.
- A `tree` operation streaming `{components, attrs}` for a subtree, rsync's
  file-list-first idea, so a many-small-files transfer over a high-RTT link
  is one request rather than four round trips per file. Bulk data then flows
  as `{index, offset, data}` chunks against that list, written to a temporary
  name and renamed into place.

Deliberately avoided: server-interpreted path strings, the `longname` text
field, 32-bit times, numeric uid and gid, text mode, Windows-style sharing
and access masks, byte-range locks in the core, a separate EOF round trip to
end a listing, and the 32 KiB folklore limit in place of advertised limits.

## 4. Server privilege separation (noiseshd)

Go cannot fork without exec, so OpenSSH's fork-of-monitor trick is off the
table and we get the "disjoint address spaces" property OpenSSH is still
working toward for free. Each role is a separate exec of a role binary, spawned
with `SysProcAttr{Chroot, Credential, Setsid, Pdeathsig}` and handed its
endowment as file descriptors via `ExtraFiles`. A UDP socket cannot be handed
off per connection the way an accepted TCP socket can, so the topology differs
from sshd's:

```
 noiseshd (root; tiny; parses config; opens socket + key file; spawns; brokers)
   |-- noiseshd-key       (uid noisesh, pledge/cap_enter, 1 fd)
   |       holds the static private key; answers DH/decapsulate requests only
   |-- noiseshd-transport (uid noisesh, chroot, sandboxed, no file or socket authority)
   |       owns the UDP socket fd; runs QUIC and every Noise handshake;
   |       asks noiseshd-key for static operations; relays ciphertext afterwards
   |-- noiseshd-session   (uid = authenticated user, one per connection)
           receives the Noise cipher states + a socketpair to transport;
           decrypts, runs channels, execs the shell, opens the PTY itself
```

Flow for one connection:

1. transport completes the handshake, learning the client's static public key
   and requested username (sent in the first encrypted handshake payload).
2. transport asks noiseshd: "is key K authorized for user U?" with a
   permitted-request state machine like sshd's monitor (typed, length bounded,
   fatal on violation, each request allowed at most once).
3. noiseshd reads U's authorized keys as U (not as root reading paths), and on
   success spawns noiseshd-session as U with: one end of a fresh socketpair
   whose other end it hands to transport, and nothing else. No config, no
   sockets, no key material.
4. transport sends the cipher states to the session process over that
   socketpair and zeroes its copy. From then on it relays opaque bytes between
   the QUIC stream and the socketpair.

What this buys over sshd: the root process never touches network bytes or
session keys; the key holder cannot be used as an oracle for anything but
Noise static operations on data it validates; the session process has only
the user's own authority. What it costs: one extra copy per record through the
transport process, and the transport process is a shared component for all
connections (compromise before handoff compromises that connection, same as
sshd's pre-auth child).

Sandboxing has two layers that compose. Inside each process, the mechanism
that matches the authority design: Capsicum on FreeBSD and HardenedBSD (your
platform; `cap_enter` after setup, rights limited per descriptor), pledge on
OpenBSD, Landlock plus `no_new_privs` plus rlimits on Linux, and seccomp only
with a per-Go-version allowlist because the runtime's syscall needs are a
moving target. Around a process, optional outer containment the operator
configures: a FreeBSD jail (Go can attach a child at spawn with
`SysProcAttr.Jail`; HardenedBSD adds PIE, ASLR and W^X hardening, whose
interaction with the Go runtime is unverified and needs a scout before we rely
on it) or a chroot on Linux. The Agoric paper endorses exactly this: least
authority by design inside, containment imposed from outside on what remains.
Rlimits are set after the runtime raises `RLIMIT_NOFILE` at init.

D3 resolved 2026-12-08: **one server binary**, `noiseshd`, which re-execs
itself with a role flag (`--role key|transport|session`) for each child. Each
role is still a separate process with its own address space and endowment;
only the on-disk binary is shared. The role dispatch is one `switch` in
`cmd/noiseshd/main.go`, so splitting into separate binaries later, as OpenSSH
did, is a build change and not a design change.

## 5. Client side (noisesh, noisesh-agent)

`noisesh-agent` holds decrypted identity keys in memory and performs the
static key operations for handshakes. It speaks our own CBOR protocol over a
unix socket in `XDG_RUNTIME_DIR`, with ssh-agent's constraints: lifetime,
confirm-per-use, lock/unlock. It decrypts key files with the Argon2id format
from section 7.

Connection sharing (ControlMaster for free): the first `noisesh` to a given
(host, port, user, protocol) becomes the master and listens on a hashed socket
in `XDG_RUNTIME_DIR`; later invocations pass fds 0/1/2 over SCM_RIGHTS and
open a new channel on the existing connection. Default on, with
`ControlMaster auto` semantics, no user-visible path management.

D4 resolved 2026-12-08: **separate processes**, as OpenSSH does.
`noisesh-agent` holds identity keys and nothing else. The `noisesh`
connection master holds session keys and streams and never sees an identity
private key. **No agent forwarding, ever.** It is transitive trust that
RFC 9987 itself says should be off by default, and it is the feature that
made session binding necessary in OpenSSH; we do not implement it rather
than secure it. Agent requests do carry session binding, because Noise makes
it free: in XX the server's static key arrives in message 2 before the
client's static operations in message 3, and in pqXX the client's static
decapsulation is on message 4. So every `DH` or `Decapsulate` request
includes the protocol instance hash, the peer's static public key and the
handshake hash so far, and the agent can enforce per-key destination
constraints and show "allow for host X?" in a confirm prompt without an
extra round trip.

ssh compatibility surface is exactly the list in section 2, plus `-W`
(stdio forward, so noisesh can be a ProxyCommand), `-J`, `-s`, `-N`, `-n`,
`-t`/`-tt`, `-F`, `-E`. Every other ssh flag is accepted and ignored with a
warning under `-v`, so scp and sftp's hard-coded `-o` options do not break us.

### 5.1 Agent key backends: hardware tokens and Sequoia (`research/07`)

The agent's job per handshake is a raw X25519 agreement (two per XX) or a
KEM decapsulation (one per pqXX), never a signature. That decides what can
back a static key:

- **Works today for X25519:** YubiKey 5.7+ PIV (GENERAL AUTHENTICATE
  returns the raw shared secret; slot 9D or the retired slots 82 to 95 with
  PIN-once and touch-cached policies so one touch covers a handshake), any
  OpenPGP card 3.4 device with a Curve25519 decryption subkey (PSO:DECIPHER
  returns the raw secret; YubiKey 5.2.3+, Nitrokey 3, Gnuk), and PKCS#11 3.0
  HSMs with Montgomery keys such as Luna. Not YubiHSM 2, not TPMs in practice,
  and not FIDO2, which has no raw agreement at all; FIDO2 can at most gate a
  software key through `hmac-secret`.
- **ML-KEM decapsulation on a personal token: nothing shipping.** YubiKey has
  a public PQC beta since 2026-11, OnlyKey has microcontroller firmware, cloud
  KMS services have it. We plan for it through the backend interface and do
  not depend on it.
- **Half-hardware hybrid, the default when a token is present.** hpqc's
  `MLKEM768-X25519` is a combiner over independent legs, and the X25519 leg's
  decapsulation is just the raw agreement plus a PRF the agent computes. So
  the X25519 leg runs on the token and the ML-KEM leg in agent memory, and
  the split-PRF combines them. Stealing the key file then still does not let
  a classical attacker impersonate the user; a quantum attacker needs both
  the file and the token. One token operation per pqXX handshake.
- **Sequoia cannot serve raw agreement, by design.** OpenPGP's ECDH (RFC 9580)
  and its PQC composite (RFC 9980) both apply a KDF and AES key unwrap inside
  the decrypt operation, so `sequoia-keystore`, `gpg-agent` and every OpenPGP
  decrypt API return an unwrapped session key, never the shared secret. The
  `openpgp-card` crate and Go's `go-openpgp-card` talk to the card directly
  and do return it, which is why the OpenPGP-card backend above works while a
  Sequoia-keystore backend does not. RFC 9980's combiner is also
  wire-incompatible with hpqc's.
- **Where Sequoia fits:** identity and trust, not key custody. Carry the
  noisesh public key as an OpenPGP notation on the user's certificate so
  authorized keys can be derived from WKD, keyservers or an organisation's
  OpenPGP CA; sign releases and protocol bundles with `sq`; borrow `sq`'s
  CLI conventions. Post-MVP.

Architecture, copied from OpenSSH's `ssh-pkcs11-helper` and `ssh-sk-helper`:
vendor libraries and PC/SC never load into the agent. A `noisesh-agent
--helper` subprocess owns them and speaks a tiny protocol, `DH(slot, peer)`
and `Decapsulate(slot, ct)`, with an allowlist of provider paths. The agent
itself holds software keys and the combiner. Interfaces:

```go
type NIKEBackend interface { Scheme() string; Public() []byte; DH(peer []byte) ([]byte, error) }
type KEMBackend  interface { Scheme() string; Public() []byte; Decapsulate(ct []byte) ([]byte, error) }
func NIKEAsKEM(b NIKEBackend) KEMBackend                  // hpqc adapter PRF in software
func Combine(name string, legs ...KEMBackend) KEMBackend  // hpqc split-PRF in software
```

Backends: `softkey` (MVP); `piv`, `openpgp-card`, `pkcs11` are post-MVP.

Multi-factor identity follows from this with no protocol change: because the
combiner runs each leg independently, the legs of one hybrid key can live in
different holders (software file, one or more tokens, a remote KMS), each
with its own touch, PIN or confirm policy. The wire sees one composite public
key. All legs are required (all-of-n, not a threshold). For classical XX this
needs the N-ary NIKE hybrid in hpqc (section 9). The MVP
ships `softkey` only; the interfaces exist because the second implementation
is named here, per section 7a.

## 6. Configuration

TOML, parsed with go-toml/v2 in strict mode so unknown keys are errors with
line numbers. One per-user directory, `~/.noisesh` (`$NOISESH_HOME` if set), like
`~/.ssh`:

```
~/.noisesh/config.toml                        client
~/.noisesh/<name>.toml                        protocol instances (shared shape)
~/.noisesh/known_hosts.toml                   pinned host keys
~/.noisesh/authorized.toml                    keys allowed to log in as me
~/.noisesh/keys/                              identity key files
$XDG_RUNTIME_DIR/noisesh/                     agent and master sockets ($TMPDIR/noisesh-<uid> if unset)
/etc/noisesh/noiseshd.toml, /etc/noisesh/<protocol>.toml, /etc/noisesh/host_key
```

The matching-config problem you flagged is real and this is the proposed
answer, in three layers:

1. **Protocol files are identical on both sides.** Client `[[host]]` entries
   and server `[[listener]]` entries both say `protocol = "pq-default"` and
   include the same file. The protocol table has no client-only or
   server-only fields, by construction.
2. **The protocol string is self-describing.** `noisesh-keygen protocol show`
   prints `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b`, and
   `noisesh-keygen protocol import <string>` writes the TOML file. An admin
   can hand a user one line.
3. **Keys are scheme-typed.** An hpqc public key file already names its
   scheme, so a KEM mismatch is caught when the key is parsed, with a clear
   message, before any packet is sent. The host line a server operator
   publishes is `noisesh://host:port/#proto=<string>&key=<pem-or-base64>`,
   and `noisesh-keygen host add <url>` writes both the known-hosts entry and
   the protocol file.

A server may run several listeners, each with its own protocol instance, so an
operator can migrate from one instance to another without a flag day.

Example client config:

```toml
[defaults]
protocol = "pq-default"
agent    = true

[[host]]
name     = "build"
address  = "build.example.net:7447"
user     = "d"
identity = "work"
transport = "quic"

[[host]]
name     = "hidden"
address  = "pigeonhole:abc123..."
transport = "katzenpost"
protocol  = "pq-paranoid"
```

D5 resolved 2026-12-08: the default port is 7447 and does not matter. The
documentation recommends choosing a fresh random high port for every
deployment, and `noisesh-keygen host add` records whatever port the operator
chose, so clients never depend on the default. `noiseshd` refuses to start if
no `listen` address is configured, rather than silently using the default.

## 7. Key files and noisesh-keygen

PEM label `NOISESH PRIVATE KEY`, body is deterministic CBOR:

```
v, kind ("nike"|"kem"), scheme (hpqc name), pub (bytes), comment,
kdf {name:"argon2id", salt, t, m_kib, p}, aead "xchacha20poly1305", nonce,
ct = AEAD(key, nonce, plaintext = private seed/scalar, aad = all fields above)
```

Defaults: Argon2id t=3, m=64 MiB, p=4 (RFC 9106 second set), tunable with
`--kdf-memory`/`--kdf-time`, parameters persisted, capped on decrypt. Public
key files are the existing hpqc PEM format, so other hpqc tools read them.

`noisesh-keygen` subcommands: `key new --scheme <name>`, `key pub`,
`key passwd`, `key fingerprint`, `protocol show|import|new`, `host add`,
`completion bash|zsh|fish`.

## 7a. Modularity rules for the MVP

The MVP is small in features and deliberate about seams. The rule for choosing
between an interface and a concrete type:

- **Interface** where we already know a second implementation will exist and
  can name it: `transport.Conn/Dialer/Listener` (QUIC now, TCP and external
  programs later); the agent's static-key operation (in-process key now,
  agent socket later); the sandbox (Capsicum, pledge, Landlock); the
  authorized-keys and host-key stores (TOML files now, something else later).
- **Concrete type** everywhere else: frames, channels, the protocol instance,
  config structs, key file format. These are the protocol; a second
  implementation of them would be a different protocol, not a plugin.
- **hpqc's own interfaces** (`kem.Scheme`, `nike.Scheme`) are the agility
  boundary. noisesh never names a concrete scheme in code, only in config
  and in named default constants.
- **Named constants for every policy number and string**: patterns, window
  sizes, frame limits, KDF parameters, port, ALPN, PEM labels, socket names.
  One file per package collects them so a reviewer can read the policy in
  one place.
- **One implementation per interface in the MVP.** An interface with one
  implementation is allowed only when the second one is named in this plan.
  Nothing else gets an interface "just in case".

## 8. Repositories and layout

Decided 2026-12-08: Go first, in its own repo `katzenpost/noiseshell_go`.
Later implementations get their own repos, `noiseshell_lean` and then
`noiseshell_rust`. Layout of `noiseshell_go`:

```
cmd/                 one subdirectory per CLI binary
  noisesh/  noiseshd/  noisesh-agent/  noisesh-keygen/
protocol/ noise/ frame/ mux/ channel/ transport/ keyfile/ config/ agent/
sshcompat/ term/ privsep/ sandbox/
                     library packages at the module root: the public API that
                     katzenpost and others import (github.com/katzenpost/noiseshell_go/<pkg>)
internal/            cli, version: helpers for the binaries only
docs/                design notes, protocol description, research notes
completions/         bash, zsh, fish files generated at build time
```

D6 resolved 2026-12-08: no spec repo. The language-neutral specification and
the test vectors live in `noiseshell_go/docs/`. Frame layouts in the spec are
written in CDDL (Concise Data Definition Language, RFC 8610), the grammar
notation for CBOR, so the Lean and Rust implementations read one unambiguous
definition and captured frames can be validated against it. CDDL is notation
in the documents, not a build dependency.

Config files are **not** compatible with OpenSSH and are not meant to be:
TOML with string fields naming hpqc schemes is the point. Only the CLI flag
subset in section 2 is compatible, because rsync, git, scp and sftp invoke
their transport by flags, not by config.

README for each follows the katzenpost checklist: one audience, one sentence,
"is it for you", fastest path, map, link out, status, testing/contributing/
licence, every command verified. Licence AGPL-3.0-only, matching hpqc.
CLI framework: cobra, because it generates bash/zsh/fish completions natively.
CI mirrors hpqc's (`go test ./...` on Linux, macOS, FreeBSD).
Windows is not supported.

## 9. Changes to hpqc and nyquist

- nyquist: delegate static-key operations to an interface so an agent can
  hold the key. Needed for phase 3. I will look at `handshakestate_dh.go`
  and `handshakestate_kem.go` and propose the smallest change.
- nyquist: confirm the combiner KEM names from hpqc round-trip into pattern
  names without surprises (`MLKEM768-X25519-HQC` contains hyphens, fine for
  Noise strings, but check the parser).
- hpqc: generalise `nike/hybrid` to N legs with an exported constructor and
  hash the concatenated secrets, mirroring the KEM combiner. Not blocking.
- hpqc: `ByName` returns nil on unknown names; noisesh will wrap it to return
  an error listing valid names.

## 10. Phases

Each phase ends with a PR per repo, tests, and README updates.

| Phase | Deliverable | Proves |
|---|---|---|
| 0 | Repos, spec skeleton, READMEs, CI, cobra skeletons with completions | Conventions |
| 1 | `protocol` (TOML to protocol instance to nyquist handshake), frames, channels, key file format, `noisesh-keygen` | Agility by string |
| 2 | `noisesh` and a single-process `noiseshd --no-privsep` over both MVP transports (`quic`, `tcp`, `socks`; tested against a local Tor onion service): exec, pty, exit status, ssh flag subset, connection master (first `noisesh` holds the connection, later ones pass fds over a unix socket and open a channel); rsync and git end-to-end tests | Drop-in compatibility; transport interface holds |
| 3 | Four-process `noiseshd` with sandboxes; `noisesh-agent`; nyquist delegation | Authority separation |
| 4 | File mode; port forwarding (`-L`, `-R`, `-D`); `pigeonhole` transport to kpclientd | File protocol, forwarding, mixnet transport |
| 5 | Predictive echo with `echo_ack`, QUIC roaming via `AddPath`, output pacing | mosh parity |
| 6 | Spec freeze for v1, CDDL schemas, test vectors | Rust and Lean can start |
| later | Out-of-process transport plugins (separate programs over IPC); Reticulum; hardware key backends (PIV, OpenPGP card, PKCS#11); other handshake patterns only if a use case appears | Post-MVP |

Phases 0 through 5 are the MVP. Phase 6 freezes the spec. Nothing in
"later" may shape the MVP except through the interfaces in section 7a.

## 11. Risks

- **Config mismatch UX** (section 6). Mitigated by shared protocol files,
  self-describing strings and scheme-typed keys, but we should test with a
  second person before calling it solved.
- **Agent during handshake.** Every connection does a round trip to the agent
  for the static operation; with confirm-per-use this is a prompt per
  connection, which is what `ssh-add -c` users already accept.
- **Go sandboxing on Linux.** seccomp allowlists break across Go versions.
  Lead with Landlock and Capsicum; treat seccomp as an extra.
- **Two multiplexers.** `nativemux` and `inbandmux` must stay behaviourally
  identical; one shared test suite and the CDDL frame spec are the guard.
  Per-stream key derivation is a Noise extension we must specify and vector.
- **QUIC library churn.** quic-go changes its API often and tracks the latest
  Go release. Pin, and keep the transport behind our own interface.
- **nyquist is a fork of an experimental branch.** We may become its main
  user and maintainer.

## 12. Decisions needed from you

- D1: resolved 2026-12-08. Multistream: native transport streams with
  per-stream derived Noise keys on QUIC, in-band mux on bare streams, one
  `Mux` interface above both.
- D2: resolved 2026-12-08. No SFTP implementation; research only, for design
  elements to borrow into file mode.
- D3: resolved 2026-12-08. One server binary, `noiseshd`, re-exec with a role
  flag per child process.
- D4: resolved 2026-12-08. Agent holds identity keys only, with session
  binding on every request; `noisesh` master holds session keys; no agent
  forwarding, ever.
- D5: resolved 2026-12-08. Default 7447, irrelevant by design; docs recommend
  a random high port per deployment and the server requires an explicit
  `listen` address.
- D6: resolved 2026-12-08. Go repo `katzenpost/noiseshell_go`; language-neutral
  spec, CDDL frame definitions and test vectors in its `docs/`; no spec repo.
- D7: resolved 2026-12-08. Pattern is not configurable; `kind` selects
  `pqXX` or `XX` through named defaults; any pattern remains possible in code.
- D8: resolved 2026-12-08. Out-of-process transport plugins are post-MVP;
  the MVP ships three in-process transports: `quic` (default), `tcp`, `socks`. WireGuard needs nothing: it is
  a kernel network interface and `quic` runs over it.
- D9: resolved 2026-12-08. Transport `Conn` is a stream; message-oriented
  transports hide their framing beneath it; `Caps.RecordSizeHint` is advisory.

## 13. Three implementations (added 2026-12-08)

The same four binaries are implemented three times: `noiseshell_go`,
`noiseshell_lean`, `noiseshell_rust`, in that order. Go is the reference
implementation; its `docs/` holds the spec, CDDL and test vectors, and the
other two consume them.

Cross-verification:
- Shared test vectors for every layer: key files, protocol instance strings,
  handshake transcripts, per-stream key derivation, frames, file-mode
  requests. Each implementation both generates and checks them.
- Interop matrix in CI: every client against every server, over `quic`,
  `tcp` and `socks`, running the rsync and git end-to-end tests.

Comparison, published as a table in `docs/` and kept current by CI:
- Benchmarks with the same workloads: handshake latency per protocol
  instance, bulk throughput per transport, small-file tree transfer,
  keystroke round trip.
- Binary size per binary, stripped and unstripped, static where possible.
- Clean and incremental compile time.
- Dependency chain: direct and transitive count, depth, number of distinct
  maintainers, unsafe or FFI code in the chain.
  Decision (2026-12-13, replacing the vouchers of 2026-12-10): the
  pigeonhole transport is built on pigeonhole_protocols' Go service
  framework (`go/pigeonservice`, a pinned commit), which the Rust
  implementation's framework is wire compatible with, so that
  noiseshell_go and noiseshell_rust interoperate. noiseshd is a Pigeonhole
  service that links with the voucher routers and advertises itself in the
  service directories; noisesh reaches it by service id, minting a contact
  voucher that a router forwards to the service. Each connection is one
  framework session, its boxes in pigeonhole_protocols' `protocols/stream`
  form; operator-minted vouchers and the links they opened are gone
  (spec section 13). Direct invites (a voucher the service hands out, for
  a client without directories) wait for `Service.Offer` in the Go
  framework, which the Rust one has.
  Decision (2026-12-12, reversing 2026-12-09): the pigeonhole transport
  uses katzenpost's own Go thin client (`client/thin`, pinned to
  v0.0.113) rather than a copy of it in this repository. The copy saved
  size in tagged builds but duplicated code the katzenpost project owns
  and would drift from the unversioned daemon protocol. The size is a
  dependency problem to fix upstream (`client/thin` reaches prometheus
  and the CLI helpers through `client/config` and `core/wire`), and it
  costs only `-tags pigeonhole` builds.
  Decision (2026-12-10): the transport is optional and experimental,
  built only with `-tags pigeonhole` (default builds neither include nor
  link it), and clients reach a server with Contact
  Vouchers minted per client by the operator, replacing the rendezvous
  address, whose write capability let any client read others' connect
  boxes and write into their streams (spec section 13).
- Package ecosystem risk: Go modules (checksum database, proxy, minimal
  version selection, no install scripts), Cargo (crates.io, build scripts and
  proc macros run at build time, `cargo vet` and `cargo audit`), Lake and
  Reservoir (git-pinned, small ecosystem, few audited crypto packages).

Known constraint for Lean: there is no Lean QUIC, TLS 1.3, Noise or ML-KEM
ecosystem. The Lean binaries will reach hardware through FFI for some of
transport and primitives, and the proofs will cover the protocol core: state
machines, framing, combiner, key derivation. How far pure Lean goes is a
decision to make when `noiseshell_lean` starts.
