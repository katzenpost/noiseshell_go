# Pigeonhole transport (experimental)

`transport = "pigeonhole"` carries connections over the Katzenpost mixnet
(spec section 13), reached through a local `kpclientd` (whose socket the
entry names with `daemon`) by way of our own `thinclient` package. It is
optional and experimental, and built only on request:

```sh
go build -tags pigeonhole ./cmd/...      # default builds neither include nor link it
```

A default build that meets `transport = "pigeonhole"` stops with an error
naming the tag.

Clients get in with **Contact Vouchers**, one per client, the protocol
other Katzenpost applications (hushphone, katzenqt) use. The operator
mints one and hands its code to the user out of band:

```sh
noiseshd pigeonhole voucher new --name alice > alice.voucher   # code on stdout, check digits on stderr
noiseshd pigeonhole voucher list
noiseshd pigeonhole voucher revoke --name alice                # a pending voucher, or alice's link
```

The user saves the code in a file and names it in their `[[host]]`
(`voucher_file = "~/.config/noisesh/hidden.voucher"`, with
`address = "pigeonhole:hidden"` as the label of the link; spec section 13
has a full entry). The first connection redeems the voucher, which then
becomes a *link* both sides keep across restarts: later connections run
over it without the voucher. Read the caveats before using it:

- **Latency.** One box write or read is about 25 s across the mixnet
  (research/05), so `Caps().RTTHint` is 30 s, a pqXX handshake takes
  minutes, timers stretch to match, and the send clock batches up to
  15 s of output per record (PLAN 3.3a). An interactive shell is
  unrealistic; `noisesh host command` and `noisesh file` are the use cases.
  The first connection redeems the voucher first: a few more round trips.
- **Vouchers are bearer tokens until used.** Whoever redeems a code first
  gets that link (and still needs an authorized key to log in); the
  intended user's redemption then fails, so they know. Hand each code to
  one person over a trusted channel and compare the check digits. A used
  voucher is worthless. One connection at a time per link.
- **Expiry.** Replicas keep a box for one to two weeks: redeem a voucher
  within a week of minting it.
- **Privilege separation.** The transport role opens the listener before
  its sandbox, but it reads and writes `state_dir` after it, which the
  Capsicum and Landlock sandboxes forbid: run a pigeonhole listener with
  `--no-privsep`, or with `NOISESH_NO_SANDBOX=1`, and `sandbox =
  "best-effort"` in `noiseshd.toml` (under the default `required` both are
  startup errors), until the store works through a directory descriptor.
- **Dependency.** The daemon is reached through `thinclient`, a client of
  this repository that speaks kpclientd's wire protocol (length-prefixed
  CBOR request and response maps over the daemon socket) as of katzenpost
  v0.0.113 and implements only the handshake, the Pigeonhole requests and
  the four voucher requests the transport needs. The price is wire
  compatibility: the daemon protocol is pre-1.0 and unversioned, so a
  kpclientd from another release may not understand these messages;
  `thinclient`'s tests check its encodings against the upstream
  thin_client test vectors. With the tag, `noisesh` links 375 packages
  in 27 modules (11.8 MB stripped), against 366 in 25 (11.6 MB) without;
  the katzenpost monorepo import `thinclient` replaced had made it 556
  packages in 140 modules (19.9 MB).

