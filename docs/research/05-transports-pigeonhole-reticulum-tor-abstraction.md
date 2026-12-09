# noisesh transport scouting report

Clones (shallow, read-only, untrusted): `/tmp/claude-1001/-home-human/055bdc2d-1039-4b55-9093-c73f7f4cdef5/scratchpad/transports-src/katzenpost` and `.../transports-src/thin_client`. All file paths below are under that directory. Not fetched: `https://katzenpost.network/docs/client_integration/` (404, both with and without trailing slash; the thin.go doc comment links to it but it has moved to `/docs/thin_client_howto/` and `/docs/thin_client_api_reference/`).

## 1. Katzenpost Pigeonhole via the thin client

**Wire protocol to kpclientd.** Unix domain socket (path, expanded; Rust client uses Linux abstract namespace `\0...`) or TCP or WebSocket, carrying 4-byte big-endian length-prefixed CBOR `Request`/`Response` structs; max frame 40 MiB. `katzenpost/client/thin/thin.go:761-830`, `katzenpost/client/thin/transport/transport.go`, `thin_client/src/transport/unix.rs:17-30`. Handshake: daemon sends ConnectionStatus, then PKI doc; client sends a `SessionToken` so it can reconnect and the daemon replays in-flight ARQ (`thin.go:707-722`, `replayInFlightResends`). Spec: https://katzenpost.network/docs/specs/thinclient/

**What a "channel" is.** Channel == stream (the docs say "they denote one and the same thing"): a BACAP single-writer, multi-reader, append-only sequence of fixed-size padded boxes, each box an Ed25519-key-named 32-byte Box ID; write cap can append/tombstone and derive the read cap; read cap can only read+verify; no revocation. Strictly unidirectional. Explicit from the blog: "We always get two-way communication the same way: each party makes a channel of their own, and the two exchange read capabilities." Exchange is out of band, or via the contact-voucher protocol (one token crosses OOB, sealed to the service's key, forwarded by PKI-listed "voucher routers"). https://katzenpost.network/docs/pigeonhole_explained/ , https://katzenpost.network/blog/_print/ ("Introduction to Pigeonhole Protocol", 2026-11-05).

**Go API (`katzenpost/client/thin/pigeonhole.go`).** There is no CreateWriteChannel/ReadChannel; the primitive set is:

```go
func (t *ThinClient) NewKeypair(seed []byte) (writeCap *bacap.WriteCap, readCap *bacap.ReadCap, firstMessageIndex *bacap.MessageBoxIndex, err error)                       // :223, no network traffic
func (t *ThinClient) EncryptWrite(plaintext []byte, writeCap *bacap.WriteCap, messageBoxIndex *bacap.MessageBoxIndex) (messageCiphertext []byte, envelopeDescriptor []byte, envelopeHash *[32]byte, nextMessageBoxIndex *bacap.MessageBoxIndex, err error) // :388
func (t *ThinClient) EncryptRead(readCap *bacap.ReadCap, messageBoxIndex *bacap.MessageBoxIndex) (messageCiphertext []byte, envelopeDescriptor []byte, envelopeHash *[32]byte, nextMessageBoxIndex *bacap.MessageBoxIndex, err error)                      // :303
func (t *ThinClient) StartResendingEncryptedMessage(readCap *bacap.ReadCap, writeCap *bacap.WriteCap, messageBoxIndex []byte, replyIndex *uint8, envelopeDescriptor []byte, messageCiphertext []byte, envelopeHash *[32]byte) (*StartResendingResult, error) // :501 (+WithContext, NoRetry, ReturnBoxExists variants)
func (t *ThinClient) CancelResendingEncryptedMessage(envelopeHash *[32]byte) error                      // :670
func (t *ThinClient) StartResendingCopyCommand(writeCap *bacap.WriteCap) error                          // :753 atomic multi-box write via temp stream
func (t *ThinClient) CreateCourierEnvelopesFromPayload(payload []byte, destWriteCap *bacap.WriteCap, destStartIndex *bacap.MessageBoxIndex, isStart bool, isLast bool) (envelopes [][]byte, nextDestIndex *bacap.MessageBoxIndex, err error) // :1073 (payload ≤ 10 MB)
func (t *ThinClient) NextMessageBoxIndex(messageBoxIndex *bacap.MessageBoxIndex) (*bacap.MessageBoxIndex, error) // :920
func (t *ThinClient) GetMessageBoxIndexCounter(messageBoxIndex *bacap.MessageBoxIndex) (uint64, error)   // :983 "BACAP Idx64 counter"
func (t *ThinClient) GetPigeonholeGeometry() *pigeonholeGeo.Geometry                                   // thin.go:498 -> .MaxPlaintextPayloadLength
```

A higher-level `Conn` already exists in the monorepo (`katzenpost/pigeonservice/voucher_router/conn.go`), and it is exactly the shape noisesh would want:

```go
// Conn is a two-way Pigeonhole connection: a stream this side writes and a
// stream the peer writes. Send and Recv may be called concurrently.
func (c *Conn) Send(ctx context.Context, msg []byte) error          // ErrMessageTooLarge if > ph.MaxPlaintext()
func (c *Conn) Recv(ctx context.Context) ([]byte, error)            // polls ReadWait(pollInterval); skips tombstones
func (c *Conn) State() (*ConnState, error); func RestoreConn(...)   // persist indices across restarts
func Induct(ctx, ph common.Pigeonhole, voucher []byte, displayName string, pollInterval time.Duration) (*Conn, error) // handshake.go:168
func Route(ctx, ph common.Pigeonhole, d *common.ServiceDescriptor, voucher []byte) error                                  // link.go:106
```
with a backend interface `common.Pigeonhole` (`pigeonservice/common/pigeonhole.go:55`): `NewStream`, `Write`, `Read` (non-blocking, `ErrBoxNotFound`), `Tombstone`, `WritePayload` (copy command), `MaxPlaintext()`, voucher ops. Spec: https://katzenpost.network/docs/specs/pigeonhole_services/ ("A message is at most one box"; "saves its state after every send and receive: either side can be offline for days").

**Sizes.** Box plaintext comes from runtime geometry, not a constant. With the namenlos/docker Sphinx `UserForwardPayloadLength = 2000` (`katzenpost/docker/client-configs/namenlos.toml:161`, `client/localnet/localnet.go:37`) the "mixnet" box profile is 1549 bytes plaintext / 1569 ciphertext (https://katzenpost.network/docs/specs/reticulum/). The Reticulum "mesh" profile is 256 bytes. Big payloads: `CreateCourierEnvelopesFromPayload` (≤10 MB) + copy command, or app-level framing (docs suggest a 4-byte length prefix in the first box).

**Latency.** Blog benchmark (median of 5, seconds, namenlos mixnet, default ARQ, "two round trips over five-hop Sphinx routes"): write 1 box 25 s (24–30), 3 boxes 73 s; first read of 1 box 24 s, read 1 box 28 s, 3 boxes 67 s. Same ops over Reticulum to a local replica: 0.05 s/box; to a bridge 145 ms away: 0.15–0.20 s/box, plus "5 to 6 seconds Reticulum took to set up the Link". Docs: "do not design protocols that depend on a read completing within a tight deadline." Writes are one ARQ exchange; reads are two-phase (courier ACK, then fresh SURB fetch). All sends leave on the client's Poisson schedule.

**Reliability/ordering.** Per-box: a write completes only when a replica confirms storage (BoxAlreadyExists treated as idempotent success); a read blocks/retries until the box exists (or `NoRetry`). Stream ordering is structural: the index chain is deterministic (`Idx64` counter), a reader reads index i then i+1, and a gap manifests only as "not yet" (`BoxIDNotFound`) — the reader cannot distinguish "writer skipped i" from "not written yet", but a well-behaved writer never skips. There is no cross-participant read-after-write guarantee; the services spec notes an unacked send "interrupted midway can lose the next message to that box." Replay: courier dedups by envelope hash for 5 min; boxes are immutable once written (except tombstone), so replaying a box re-delivers identical content at the same index — your Noise nonce counter catches this. Retention: boxes GC'd after ~1–2 replica epochs (one to two weeks), so the services Conn `Refresh`es sent boxes weekly.

**Connect/accept.** None at the storage layer; only rendezvous on exchanged read caps. The services layer builds connect (`Dial`/`Route`/`Induct` + voucher routers) and accept (`OnSession` handler fed by the router link). Both are polling loops over `Read`.

**Thin client repo** (`thin_client/`): Rust (`src/pigeonhole.rs`), Python (`katzenpost_thinclient/pigeonhole.py`: `new_keypair`, `encrypt_read`, `encrypt_write`, `start_resending_encrypted_message`, `start_resending_copy_command`, `create_courier_envelopes_from_payload`, voucher ops), Lean; same wire protocol, test vectors in `testdata/vectors.json`. Pre-1.0. https://github.com/katzenpost/thin_client

## 2. Reticulum

Sources: https://reticulum.network/manual/understanding.html , https://reticulum.network/manual/reference.html , `RNS/Reticulum.py`, `RNS/Link.py`, `RNS/Channel.py`, `RNS/Buffer.py`, `RNS/Resource.py`, `RNS/Interfaces/LocalInterface.py` (raw.githubusercontent.com/markqvist/Reticulum/master/...).

- **Addressing.** Destination = 16-byte truncated SHA-256 of (app name, aspects, identity hash). Announces (167 bytes) carry pubkeys + Ed25519 signature; convergence ~1 minute network-wide. Identity = X25519 + Ed25519 keypair (`ECPUBSIZE = 32+32`).
- **Link.** 3 packets (`LINKREQUEST` 83 B, `LRPROOF` 115 B, `LRRTT` 99 B): ephemeral X25519 ECDH, proof signed by destination's Ed25519, so the link is server-authenticated and forward-secret; encryption AES-256-CBC + HMAC-SHA256 (Fernet-like), `MODE_AES256_CBC` only. Initiator may `identify()`. Establishment timeout 6 s/hop. Keepalive 360 s, stale 720 s. Link packets are individually encrypted datagrams: **no ordering, no retransmission** at the Link layer (`pending_packets` deque, dropped when full); delivery proofs are optional per packet.
- **Exact sizes.** `MTU = 500`; `HEADER_MAXSIZE = 35`; `IFAC_MIN_SIZE = 1`; `Reticulum.MDU = 464`; `Packet.ENCRYPTED_MDU = 383`, `PLAIN_MDU = 464`; `Link.MDU = floor((MTU-1-19-TOKEN_OVERHEAD)/16)*16 - 1` = **431 bytes** (katzenpost spec quotes 431); `Channel.mdu = Link.MDU - 6` = **425** (katzenpost quotes a 421-byte Channel piece; the difference is their own header; "Messages must be encoded into a single packet"); `StreamDataMessage.MAX_DATA_LEN = Link.MDU - 8` = **423** bytes per Buffer chunk. Link MTU discovery exists (`LINK_MTU_DISCOVERY = True`, 21-bit MTU field) so large-MTU paths (TCP) can negotiate bigger links; I did not verify the practical max.
- **Resource.** Reliable, integrity-checked (SHA-256 + 4-byte map hashes), windowed (WINDOW 4, MAX_FAST 75, MAX_RETRIES 16), auto bz2; segments of `MAX_EFFICIENT_SIZE = 1 MiB - 1`, up to 64 MiB auto-compress. One-shot transfers, not a stream.
- **Channel.** Reliable, in-order message delivery over a Link: 16-bit sequence (`SEQ_MODULUS = 65536`), rx ring sorted and gated on `_next_rx_sequence`, duplicates rejected, retries 5 then Link teardown, window 2 initial, max 5/12/48 by RTT class (RTT_FAST 0.18 s, MEDIUM 0.75, SLOW 1.45; window pinned to 1 when RTT > 1.45 s). One Channel per Link, multiplexed by MSGTYPE.
- **Buffer.** `RawChannelReader/Writer(stream_id 0..16383, channel)` → `io.RawIOBase` byte stream over Channel using `StreamDataMessage` (EOF bit 0x8000, compressed bit 0x4000); `Buffer.create_bidirectional_buffer(rx_id, tx_id, channel)` returns a `BufferedRWPair`. Writer truncates to 16 KiB chunks and ≤423-byte frames. This is exactly "a byte stream re-streamed over a message channel", at ~1 packet per 423 bytes, window-limited.
- **Latency.** Manual examples: 38 ms over 2 hops (IP), 1.8 s over 1 LoRa hop; link setup 5–6 s in katzenpost's TCP benchmark. Katzenpost's Reticulum spec: "Reference timeouts: 20 s to establish a Link, 60 s per request"; at SF12 a 1549-byte write takes "over 76 seconds" of airtime.
- **Implementations.** Rust: `reticulum-rs` 0.17.0 (FreeTAKTeam/LXMF-rs, EPL-2.0, interop-tested against Python 1.5.2, "Production resource and retention acceptance remain open") https://docs.rs/crate/reticulum-rs/latest ; `rns-core` 0.1.16 (lelloman/rns-rs); `rete` (no_std, pre-release); `Rusticulum` (AI-translated port). Go: **Reticulum-Go** v0.9.6 (Quad4-Software/Sudo-Ivan, Apache-2.0, claims wire compat with Python, has `pkg/link`, `pkg/channel`, `pkg/buffer`, `pkg/resource`, `pkg/transport`; TCP/UDP/Auto/WebSocket interfaces; requires Go 1.26) https://pkg.go.dev/github.com/Quad4-Software/Reticulum-Go@v0.9.6 ; **svanichkin/go-reticulum** (parity target Python 1.1.5, "work-in-progress", AI-assisted, MIT) https://github.com/svanichkin/go-reticulum. Neither is 1.0; I did not run or audit either.
- **Realistic Go integration options.** (a) Native: import Reticulum-Go's `pkg/link`+`pkg/channel`+`pkg/buffer` and either own interfaces or attach to a running `rnsd` as a LocalClientInterface — the shared instance is just HDLC-framed raw Reticulum packets over TCP 127.0.0.1:37428 or abstract unix `\0rns/<name>` (`LocalInterface.py`; `HW_MTU = 262144`; no handshake), so any implementation of the packet layer can join; this makes rnsd the "router" and Go the full endpoint stack. (b) Sidecar: a small Python process using `RNS.Link`/`Channel`/`Buffer` and exposing a length-prefixed message IPC to Go — low risk, proven stack, extra process. (c) Katzenpost itself ships `pigeonhole_rns` (Python) and a spec for Pigeonhole over Reticulum ("Replicas are authenticated only by Reticulum's classical link encryption"; "There is no post quantum authentication of replicas") https://katzenpost.network/docs/specs/pigeonhole-protocols-reticulum/ — which confirms your premise that a PQ Noise layer above Reticulum is warranted.

## 3. Other stream transports

- **TCP**: ordered reliable byte stream; binding material = none meaningful (addresses are spoofable); addr `host:port`.
- **SOCKS5/Tor**: byte stream only. Tor is TCP-only; `UDP ASSOCIATE` is not supported, so QUIC-over-Tor is impossible — a stream path must exist for Tor regardless of the QUIC MVP. Listening = onion service: either static torrc `HiddenServicePort` or control-port `ADD_ONION NEW:ED25519-V3 Port=22,127.0.0.1:2222` (needs `AUTHENTICATE` via SAFECOOKIE/HASHEDPASSWORD; service dies with the control connection unless `Flags=Detach`). https://spec.torproject.org/control-spec/commands.html . Dial latency several seconds (circuit build + rendezvous); addr `<56 chars>.onion:port`. Binding: onion address authenticates the server end-to-end only if you trust the Tor client; still carry Noise static-key auth.
- **I2P SAM v3**: control TCP 7656, `HELLO VERSION`, `SESSION CREATE STYLE=STREAM`, then one new socket per `STREAM CONNECT`/`STREAM ACCEPT` (3.2+ allows concurrent pending ACCEPTs; `STREAM FORWARD` for server mode); v3.3 PRIMARY sessions multiplex sub-sessions. "Virtual streams are guaranteed to be sent reliably and in order." Session creation "could take several seconds ... or a minute or more"; connect timeout ~1 minute. Addr: 516+ char base64 destination or `.b32.i2p`. https://i2p.net/en/docs/api/samv3

## 4. Analysis

**Comparison** (stream?, reliable+ordered?, max msg, RTT, connect model, address, binding, Go story):

- QUIC: stream; yes; unbounded; ms; connect/accept; host:port; TLS exporter / cert hash; native Go.
- TCP / Tor SOCKS / I2P SAM: stream; yes; unbounded; ms / 1–5 s / 1–10+ s; connect/accept (Tor+I2P need control-port or SAM for accept); host:port / .onion / .b32.i2p; none / onion key / destination; native Go (SAM is a trivial text protocol; Tor control via `bine`-style lib).
- Reticulum Channel/Buffer: message (423–425 B) with a byte-stream shim; yes (Channel), Link alone is unordered/unreliable; ~425 B; 40 ms (IP) to seconds (LoRa), link setup 5–6 s; connect/accept (Link request → destination); 16-byte hex dest hash; Link `hash`/`link_id` + remote identity; Go possible via Reticulum-Go (pre-1.0) or Python sidecar.
- Pigeonhole (mixnet): message; reliable, ordered by index chain, no gap/skip detection; ~1549 B box (runtime geometry) or 10 MB via copy command; ~25 s per op (one-way write ≈ read ≈ 25 s, so an app-level RTT ≈ 50–60 s); rendezvous only (two caps exchanged OOB, or vouchers via router); address = read cap bytes + first index (+ voucher); binding = (my readCap, peer readCap, start indices); native Go via thin client + kpclientd daemon (sidecar required anyway).
- Pigeonhole over Reticulum: same model, 256-byte boxes, 0.05–0.2 s per op after a 5 s link.

**Byte stream vs message Conn: go message-oriented.** Reasons: (1) Noise transport records are already discrete ≤ 65535-byte messages with an implicit counter, so `WriteMessage/ReadMessage` is a 1:1 mapping and the stream case is a 10-line length-prefix adapter; (2) the two hardest future transports (Pigeonhole, Reticulum Channel) are natively message transports with tiny or fixed MTUs, and re-streaming them (as RNS Buffer does) wastes a fixed-size box per write and buries message boundaries that Noise then has to re-find; (3) a fixed-size padded box wants exactly one Noise record per box, chosen to fill it — only possible if the Noise layer knows `MaxMessageSize`. The cost: the Noise layer must segment CBOR frames to `min(65535, conn.MaxMessageSize()) - 16` and the channel layer's credit window must be expressed in bytes small enough for 1549-byte (or 256-byte!) records. For Reticulum's 425-byte Channel MDU, Noise's 16-byte tag + record header leave ~400 B of payload per message; that is workable but a 1 KiB CBOR frame becomes 3 Noise records — acceptable, since Reticulum Channel already does the sequencing.

**Do we need an unordered/lossy tier?** Not now. Every candidate either is ordered (QUIC stream, TCP, SAM, Channel, Pigeonhole index chain) or has a cheap ordered layer above it (Reticulum Link → Channel; Pigeonhole box index). Raw Reticulum Link packets and raw Sphinx `SendMessage` are the only unordered ones and neither buys anything you want. Keep the implicit nonce; declare `Ordered=true` as an invariant of the `Conn` contract rather than a capability, and revisit (explicit 64-bit nonces, WireGuard-style sliding window) only if someone wants Noise directly over UDP/Link datagrams. Caveat: Pigeonhole's "reliable" is by polling-until-present; a writer crash between `Write` and persisting the index can re-write the same index with different content (→ `BoxAlreadyExists`) — the services `Conn` handles this with `OnChange` persistence; noisesh must too, or treat BoxAlreadyExists as fatal.

**Latency.** Pigeonhole-over-mixnet is ~25 s per box each way. pqXX (3 messages) costs write+read+write+read+write ≈ 2–2.5 minutes before the first byte of channel traffic; an interactive shell is unrealistic, and even `exec`/`scp` must be designed as "fire a whole request, poll for a whole reply" (bundle the first CBOR frames with handshake message 3, use the copy command for bulk, set handshake/idle timeouts in minutes not seconds, persist session state so either party can be offline). Pigeonhole-over-Reticulum (0.05–0.2 s/op) and Reticulum Channel over IP (tens of ms) are fine for a shell; over LoRa (1.8 s/hop, 425-byte frames, window 1) a shell is barely usable, exec/transfer fine. Therefore the handshake layer must take its timeouts from the transport, not constants.

**Dial/Accept fits — with a rendezvous flavour.** Pigeonhole has no accept, but the katzenpost services layer already shows how to fake one: a server publishes/handed-out a voucher or read cap; `Listener.Accept` polls the server's inbound stream (or the voucher-router link) and returns a `Conn` wrapping (my writeCap, peer readCap). Reticulum's Destination `announce` + Link request is a true accept. So keep `Dial/Accept` but make `addr` transport-opaque and let `Listener` return a "rendezvous token" the server must distribute. Note Pigeonhole's `Conn` is symmetric and persistent across restarts — the abstraction should allow a `Conn` to be restored from saved state, which QUIC cannot; treat that as an optional capability.

**Recommended interface sketch:**

```go
type Caps struct {
    MaxMessageSize int           // Noise record (incl. tag) must fit; 0 = unbounded (stream)
    RTTHint        time.Duration // 1ms QUIC, 2s Tor, 30s pigeonhole-over-mixnet; drives handshake/idle timeouts
    Persistent     bool          // Conn survives process restart (pigeonhole); Noise must support rekey/resume
    Migrates       bool          // QUIC connection migration; peer addr may change
    Rendezvous     bool          // Accept needs an out-of-band token (pigeonhole)
    Streams        int           // >0: transport multiplexes natively (QUIC); may skip CBOR channels later
}
type Conn interface {
    WriteMessage(ctx context.Context, m []byte) error  // m ≤ Caps().MaxMessageSize, atomically delivered or error
    ReadMessage(ctx context.Context) ([]byte, error)   // in-order, reliable; next message or error
    Close() error
    Caps() Caps
    Binding() []byte      // QUIC: TLS exporter; Reticulum: link_id||remote identity hash; pigeonhole: H(readCapA||idxA||readCapB||idxB); TCP: nil
    LocalAddr, RemoteAddr() string
}
type Dialer   interface{ Dial(ctx context.Context, addr string) (Conn, error) }
type Listener interface{ Accept(ctx context.Context) (Conn, error); Addr() string /* QUIC host:port; onion; b32.i2p; RNS dest hash; pigeonhole voucher/readcap token */; Close() error }
// adapter: StreamConn(io.ReadWriteCloser) Conn  — 4-byte BE length prefix, MaxMessageSize = 65535+16
```
Also: pass `ctx` to Read/Write (poll-based transports need cancellation); make the Noise layer compute record size as `caps.MaxMessageSize - 16` and pad to the box when `MaxMessageSize` is a fixed box size (uniform box sizes are the whole point of Pigeonhole). Minimum capability set worth declaring: `MaxMessageSize`, `RTTHint`, `Binding` (presence), `Persistent`, `Migrates`, `Rendezvous`. Drop `Ordered`/`Reliable` as capabilities — make them the contract.

**Uncertain / not verified:** Reticulum Link MTU discovery's practical maximum over TCP interfaces (code has a 21-bit field; untested); whether Reticulum-Go's Channel/Buffer are interop-tested against Python (README claims yes via `tests/crossref`, not independently checked); Katzenpost's exact BACAP `MessageBoxIndex` layout (hpqc not cloned; only the `Idx64` counter accessor is documented); whether kpclientd's Reticulum mode is exposed through the Go thin client today (the benchmark used Python `pigeonhole_rns`); and the katzenpost docs' statement of Channel MDU (421) versus the 425 I derived from `Channel.py` — the 4-byte gap is probably their request-id header.
