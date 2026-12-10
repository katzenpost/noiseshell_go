# noiseshell_go

This README is for a contributor who wants to build the repository, run a
server and a client on one machine, and follow the design as it is
implemented. Operators have nothing to deploy yet.

noiseshell_go is the Go reference implementation of noisesh, a remote shell
and file transfer suite whose only security layer is a Noise or PQ Noise
handshake instantiated from [hpqc](https://github.com/katzenpost/hpqc)
primitives named in a config file, carried over QUIC, TCP or SOCKS, with
sshd-style privilege separation on the server and `ssh`-compatible flags for
rsync and git.

## Is it for you?

Only for reading, contributing and trying on loopback. Phase 3a works end
to end: `noiseshd` serves exec and interactive shell sessions over `quic`,
`tcp` and `socks`, privilege-separated by default (a broker, a key holder,
a transport and one session process per connection, each sandboxed where
the platform allows; `--no-privsep` keeps the single-process development
path), `noisesh` runs remote commands and shells with ssh's flag subset
and shares one connection between concurrent invocations (ControlMaster),
and rsync and git use it as their transport. Run unprivileged the server
serves only its own account; run as root it serves every account, though
root-mode uid switching has had little real-world exercise yet. File mode
(`noisesh file`) copies files and trees over our own protocol and `-L`,
`-R` and `-D` forward TCP ports. It does
not implement the SSH protocol or SFTP,
its config files are not OpenSSH's, and it has had no security review. If
you need a remote shell today, use [OpenSSH](https://www.openssh.com/).

## Fastest path

Requires Go 1.27 and a C compiler (hpqc's CTIDH legs are cgo). The first
build compiles hpqc and quic-go and takes a few minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build
export PATH=$PWD/bin:$PATH

# Server: a host key, a protocol file, a config with one listener.
mkdir -p /tmp/srv
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/srv/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/srv/pq.toml
cat > /tmp/srv/noiseshd.toml <<'EOT'
host_key  = "/tmp/srv/host_key"

# Sandbox policy (default sandbox = "required"): on FreeBSD the QUIC transport
# is only partially confined and must be acknowledged; on macOS, which has no
# sandbox mechanism, use sandbox = "best-effort" instead.
sandbox_allow_partial = ["transport-quic"]
[[listener]]
transport = "quic"
listen    = "127.0.0.1:7447"
protocol  = "/tmp/srv/pq.toml"   # the protocol file (relative: from this file's directory)
EOT
noiseshd --config /tmp/srv/noiseshd.toml &   # privilege-separated (--no-privsep, one process, needs sandbox = "best-effort")
# prints:  host line: noisesh://127.0.0.1:7447/#key=...&proto=Noise_pqXX_...

# Client (same user): an identity, authorize it, pin the host, name the host.
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --no-passphrase   # writes $XDG_DATA_HOME/noisesh/keys/id_mlkem768-x25519
noisesh-keygen key pub ~/.local/share/noisesh/keys/id_mlkem768-x25519 > /tmp/me.pub
noisesh-keygen host add 'noisesh://127.0.0.1:7447/#key=...&proto=...' --name pq   # paste the host line
cat >> ~/.config/noisesh/config.toml <<'EOT'
[[host]]
name     = "local"
address  = "127.0.0.1:7447"
protocol = "pq"
EOT
# authorized.toml: the server reads $XDG_CONFIG_HOME/noisesh/authorized.toml of its own user
printf '[[key]]\nscheme = "MLKEM768-X25519"\nkey = "%s"\n' "$(sed -n 2p /tmp/me.pub)" >> ~/.config/noisesh/authorized.toml

noisesh local uname -a
echo hello | noisesh local cat
noisesh local                       # interactive shell on a pty; a second noisesh local shares the connection
noisesh file put ./README.md local:README.copy   # file mode: our own CBOR protocol, 9P-style handles (no SFTP)
noisesh file ls local; noisesh file get -r local:docs ./docs-from-remote
noisesh -N -L 8080:localhost:80 -D 1080 local     # port forwarding; -R 2222:localhost:22 for the reverse direction
rsync -e noisesh -a ./docs/ local:/tmp/docs-copy/
GIT_SSH_COMMAND=noisesh git clone ssh://local:7447/path/to/repo.git
make test
```

(The `sed -n 2p` works for a one-line PEM body such as X25519; for longer
keys join the body lines first.) On FreeBSD `make` (bmake) and `gmake`
both work; the Makefile avoids GNU-only syntax.

To keep the identity key out of `noisesh` entirely, run the agent and add
the key to it; `noisesh` uses the agent automatically when its socket
exists (`-o IdentityAgent=none` opts out):

```sh
eval "$(noisesh-agent)"                      # starts it in the background; sets NOISESH_AUTH_SOCK, NOISESH_AGENT_PID
noisesh-agent add ~/.local/share/noisesh/keys/id_x25519 \
  --host 127.0.0.1:7447 --lifetime 1h
noisesh-agent list
noisesh local uname -a                       # the handshake's DH runs in the agent
eval "$(noisesh-agent -k)"                   # stops it and unsets both
```

`noisesh-agent lock` works as ssh-agent's does: it hides the keys and
refuses every operation until `unlock`, but the decrypted keys stay in the
agent's memory; `remove`, `remove-all`, a key's lifetime or stopping the
agent are what clear them. The lock passphrase is kept only as an Argon2id
hash, and failed unlocks are answered after a growing delay. `--confirm`
prompts on the agent's terminal, which a daemonised agent does not have:
run `noisesh-agent -D` in a terminal for confirm keys. The agent serves only
its own uid (checked on every connection) and at most 32 connections at once.

## FreeBSD package

`packaging/freebsd/security/noiseshell/` is a ports-tree-style port
(`USES=go:modules`, cgo on): it installs the four binaries (`noiseshd` in
`sbin`), the shell completions, a `noisesh` service account and a
`noiseshd` rc.d script, with the server's configuration under
`/usr/local/etc/noisesh` instead of `/etc/noisesh` (the build sets
`config.SystemConfigDir`; `make SYSCONFDIR=...` does the same for a plain
build). Build it in place or with poudriere as
[packaging/freebsd/README.md](packaging/freebsd/README.md) describes, then:

```sh
pkg add noiseshell-*.pkg
sysrc noiseshd_enable=YES
service noiseshd start                    # first start: host key, protocol, config
noiseshd host-line                        # publish it; clients pin it (host add -)
```

Like sshd's host keys, the first start creates whatever is missing: the
host key, `pq.toml` (the protocol file) and `noiseshd.toml` with one tcp listener
on a random high port. Existing files are never touched.

The rc.d knobs are `noiseshd_enable`, `noiseshd_config`, `noiseshd_flags`,
`noiseshd_pidfile`, `noiseshd_kem` and `noiseshd_port` (first start only)
and `noiseshd_jail_*` (run the daemon in a throwaway jail; off by default,
recommended with quic). Upstreaming the port to the FreeBSD ports tree is
a later step, after a release tag.

## Sandbox

The key and transport roles confine themselves after setup (Capsicum on
FreeBSD, Landlock with no_new_privs on Linux, pledge on OpenBSD), check
the result (FreeBSD `cap_getmode`; Linux no_new_privs, the Landlock ABI
and a refused probe open) and report it to the broker, which logs
`sandbox status role=... mechanism=... mode=full|partial|none` at Info.
`noiseshd.toml` sets the policy:

```toml
sandbox = "required"                        # the default; or "best-effort"
sandbox_allow_partial = ["transport-quic"]  # acknowledged partial modes
```

Under `required` the server exits with an error if a role reports `none`
(macOS, which has no mechanism) or a `partial` mode not listed in
`sandbox_allow_partial`; `NOISESH_NO_SANDBOX=1` and `--no-privsep` are
startup errors. The one partial mode on FreeBSD is a QUIC listener
(`transport-quic`): capability mode forbids the `sendto` a UDP server
needs, so that transport gets per-descriptor rights only; run the daemon
in a jail. On Linux a kernel without Landlock is `key-no-landlock` and
`transport-no-landlock`. `best-effort` logs every report and runs
regardless. To check from outside on FreeBSD, `procstat -s <pid>` prints
`C` in FLAGS for a process in capability mode (the role pids are in the
`spawned` log lines). Details: spec section 11.5.

## Pigeonhole transport (experimental)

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

## Map

- `cmd/noisesh` — client: `[user@]host [command]`, `-l -p -i -o SendEnv= -o StrictHostKeyChecking= -o ControlMaster= -t -tt -T -q -v -G -N -n -F -L -R -D`, hidden `--passphrase-fd`; raw mode and winch on a tty; connection master or thin client. `noisesh file <ls|get|put|rm|mkdir|stat> [-r] [user@]host[:path] ...` is file mode (a host literally named `file` is written `user@file` or `file:port`).
- `cmd/noiseshd` — server: `--config`, privilege-separated by default, `--no-privsep` (all roles in one process), hidden `--role` dispatch.
- `cmd/noisesh-agent` — identity key agent: daemonises like ssh-agent (`-c`/`-s` csh or sh output, `-D` foreground for a supervisor, `-k` stop), `add <keyfile>`, `list`, `remove`, `remove-all`, `lock`, `unlock`; session binding and per-key `--host`/`--confirm`/`--lifetime` constraints.
- `cmd/noisesh-keygen` — `key new|pub|passwd|fingerprint`, `protocol show|import|new`, `host add`.
- `protocol` — `[protocol]` table to canonical Noise string and back, validated against hpqc registries.
- `noise` — XX / pqXX handshake from an instance via nyquist, Session, CipherState, per-stream keys, the hello payload.
- `frame` — CBOR frame types, deterministic encoder, strict decoder.
- `transport` — `Conn`, `Dialer`, `Listener`, `Multiplexed`, `Stream`, `Caps`; registry; `quic` (quic-go, TLS exporter binding, native streams), `tcp` (tcp: and unix: listeners), `socks` (SOCKS5 dialer; `sockstest` server for tests), `pigeonhole` (experimental, `-tags pigeonhole`: Katzenpost mixnet via `thinclient` and kpclientd; Contact Vouchers minted per client, links of two BACAP streams, persisted state).
- `thinclient` — (`-tags pigeonhole`) minimal client for kpclientd's thin-client wire protocol (katzenpost v0.0.113): length-prefixed CBOR framing, handshake, request correlation, the Pigeonhole primitives, the four Contact Voucher requests and the geometry; `thintest` is an in-process fake daemon for tests; `testdata/vectors.json` holds the upstream encodings it is checked against.
- `mux` — `Mux`, `Channel`, `Incoming` interfaces, the send clock and the control frames that flush it; `inbandmux` (records with batched frames, credit windows, session channels and control frames ahead of bulk data); `nativemux` (one QUIC stream per channel); `muxtest` (the suite both pass).
- `conn` — `Dial`/`Accept`: handshake, hello, known_hosts with StrictHostKeyChecking semantics, authorized.toml, mux selection.
- `session` — the session channel: server (exec/shell/pty/env/winch/signal, exit status) and client (stdio piping, pty request, exit code).
- `forward` — port forwarding (spec section 5.2): `direct_tcp` (`-L`, and `-D` with a SOCKS5 listener) and `forwarded_tcp` with the `tcpip_forward` global request (`-R`, port 0 allocation); the server side runs in the session role under the `[forwarding]` policy.
- `filemode` — file mode (PLAN 3.4, spec section 6): the CBOR request/reply protocol on a `file` channel with 9P-style directory handles plus one component, the server over a root directory descriptor (`openat2(RESOLVE_BENEATH)` / `O_RESOLVE_BENEATH` / `O_NOFOLLOW`), the pipelined client with `Get`, `Put`, `GetTree`, `PutTree`, and the vectors.
- `master` — connection master: hashed unix socket in `$XDG_RUNTIME_DIR/noisesh`, fds 0/1/2 by SCM_RIGHTS, CBOR request/winch/exit; a `file` request bridges the socket to a file channel.
- `term` — raw mode, size, SIGWINCH, RFC 4254 terminal modes to and from termios.
- `privsep` — the four roles as processes: supervisor (broker), key, transport, session; the `ipc` role protocol and permit table, and `relay`, the transport↔session ciphertext relay.
- `channel` — channel types, typed request bodies, type registry.
- `config` — TOML structs, strict decoding, XDG paths, known_hosts and authorized files, host resolution.
- `sshcompat` — ssh command-line parsing and `-G` output.
- `keyfile` — Argon2id + XChaCha20-Poly1305 key files, hpqc public key PEM, fingerprints.
- `agent` — key backend interfaces, the softkey backend, the Combine/NIKEAsKEM adapters, and the agent protocol, store, server and client.
- `e2e` — end-to-end tests: built binaries over every transport, rsync, git.
- `sandbox` — per-platform in-process confinement (Capsicum, Landlock, pledge) for the key and transport roles, each verified and reported to the broker as full, partial or none.
- `internal/cli`, `internal/version` — shared cobra root and version string.
- `docs/PLAN.md` — the design; `docs/research/` — the research behind it; `docs/spec/` — the wire and on-disk specification with CDDL and vectors.
- `completions/` — generated bash, zsh and fish completions (`make completions`).
- `packaging/freebsd/` — FreeBSD port (`security/noiseshell`) and rc.d script.

## Documentation

The design is [docs/PLAN.md](docs/PLAN.md). The wire and on-disk
specification, with CDDL and test vectors as they appear, is
[docs/spec/README.md](docs/spec/README.md).

## Status

Pre-alpha, phase 5c of the plan in `docs/PLAN.md`: exec and pty sessions
work end to end over `quic`, `tcp` and `socks` with rsync and git,
concurrent invocations share a connection, the server is
privilege-separated by default with per-platform sandboxes,
`noisesh-agent` holds identity keys and performs the handshake's static
operations, file mode (`noisesh file`) transfers files and trees over
our own protocol confined to a per-user root directory, `-L`, `-R` and
`-D` forward TCP ports (no unix socket forwarding), and a session's
output is paced by its flow-control window (the program blocks, the
server does not buffer, Ctrl-C reaches it at once) with control frames
and session traffic sent ahead of bulk data on `tcp` and `socks` (spec
sections 4.1 and 5.1), and on a terminal `noisesh` predicts local echo
the way mosh does (`--predict=adaptive|always|never|experimental`,
adaptive by default; the server marks with `echo_ack` where its output
covers the input) without touching the byte stream, so scrollback works.
On `quic` an interactive session roams: after 10 s without hearing from
the server the client migrates the connection to a fresh socket (QUIC
connection migration, so a laptop that changed networks carries on), and
after 6.5 s it says so on the top row ("Last contact N seconds ago"), as
mosh does. The experimental `pigeonhole` transport (`-tags pigeonhole`)
reaches a server through the Katzenpost mixnet with Contact Vouchers
(see above).
Depends on hpqc v0.0.96, nyquist v0.0.13, quic-go v0.66.0, creack/pty
v1.1.24, go-landlock v0.11.2, charmbracelet/x/ansi v0.11.6 and
go-runewidth v0.0.23 (the client's screen model); the pigeonhole
transport speaks to kpclientd (katzenpost v0.0.113's wire protocol)
without importing it. No security review.
Interoperates with:
nothing yet (no other implementation exists). Test vectors: key files
(`keyfile/testdata`), XX handshake transcripts and per-stream keys
(`noise/testdata`), frame and hello encodings (`docs/spec/README.md`),
file-mode frames (`filemode/testdata`).
Known limitations: pqXX transcripts cannot be vectored until hpqc offers
seeded encapsulation; the server serves only its own user; host keys must
have an empty passphrase; file mode follows symlinks inside the root only
on Linux and FreeBSD (elsewhere a symlink is never followed) and has no
server-side `copy_file_range` outside Linux; forwards need their own
connection (a running master does not take them) and the session role,
which runs them as the user, is not sandboxed, so it may connect wherever
the user may.
Supported platforms: Linux, FreeBSD and the other BSDs, and macOS. Windows
is not supported.

## Testing

```sh
make test      # go test ./... (includes e2e: builds the binaries, runs rsync and git if installed)
make vet       # go vet ./...
make fmt-check # gofmt
make lint      # golangci-lint if installed, otherwise skipped
go test -race ./mux/... ./conn ./session ./master ./term ./filemode ./forward
NOISESH_TEST_TOR_SOCKS=127.0.0.1:9050 go test ./transport/socks -run TestTor   # against a running Tor
go test -tags pigeonhole ./...   # with the experimental pigeonhole transport and thinclient
NOISESH_TEST_KPCLIENTD=/run/kpclientd.sock go test -tags pigeonhole ./transport/pigeonhole -run TestLive   # against a running kpclientd (many minutes)
```

CI runs the same on Ubuntu, macOS and FreeBSD (`.github/workflows/go.yml`).

## Contributing

Open a pull request against `main`; CI must pass. Policy numbers and
strings are named constants, one `consts.go` per package.

The concurrency structure (goroutines, locks, channels, shutdown order)
is modelled in TLA+ under `models/`. A pull request that changes code a
model abstracts (listed in its `covers` file) must update the model or
say `models: unchanged (<reason>)` in its description; CI checks this.
See `models/README.md`, which also says how to run TLC locally.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
