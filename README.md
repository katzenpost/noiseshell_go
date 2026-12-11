# noiseshell_go

noiseshell_go is a remote shell and file transfer suite, an OpenSSH
replacement whose only security layer is a Noise or post-quantum Noise
handshake built from [hpqc](https://github.com/katzenpost/hpqc) primitives
named in a config file.

This README is for contributors who want to build it, run a server and a
client on one machine, and follow the design. Operators trying it on
FreeBSD will find the package in [packaging/freebsd](packaging/freebsd/README.md).

## Is it for you?

It gives you `noisesh`, `noiseshd`, `noisesh-agent` and `noisesh-keygen`:
exec and interactive shell sessions, file transfer, `-L`/`-R`/`-D` port
forwarding, a connection master shared by concurrent invocations, and the
`ssh` flag subset that rsync and git use. Transports are QUIC, TCP and
SOCKS (for Tor). The server is privilege-separated like sshd, each role
sandboxed where the platform allows. On a terminal, the client predicts
local echo and roams across networks the way mosh does.

It does not speak the SSH protocol or SFTP, does not read OpenSSH config
files, and does not forward the agent. It is pre-alpha and has had no
security review: if you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

## Fastest path

Requires Go 1.27 and a C compiler (hpqc's CTIDH legs use cgo). The first
build takes a few minutes. This runs a server and a client as your own
user on loopback:

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build
export PATH=$PWD/bin:$PATH

# Server: a host key, a protocol file and a config with one listener.
mkdir -p /tmp/srv
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/srv/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/srv/pq.toml
cat > /tmp/srv/noiseshd.toml <<'EOT'
host_key = "/tmp/srv/host_key"
sandbox_allow_partial = ["transport-quic"]   # FreeBSD; on macOS: sandbox = "best-effort"
[[listener]]
transport = "quic"
listen    = "127.0.0.1:7447"
protocol  = "pq.toml"                        # relative to this file
EOT
noiseshd --config /tmp/srv/noiseshd.toml &

# Client: an identity the server accepts, and the server's host key pinned.
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --no-passphrase
noiseshd host-line --config /tmp/srv/noiseshd.toml | noisesh-keygen host add - --name pq
{ printf '[[key]]\nscheme = "MLKEM768-X25519"\nkey = "'
  noisesh-keygen key pub ~/.noisesh/keys/id_mlkem768-x25519 | grep -v -- ----- | tr -d '\n'
  printf '"\n'; } >> ~/.noisesh/authorized.toml
printf '[[host]]\nname = "local"\naddress = "127.0.0.1:7447"\nprotocol = "pq"\n' >> ~/.noisesh/config.toml

noisesh local uname -a
noisesh local                                    # a shell on a pty
noisesh file put ./README.md local:README.copy   # file mode (not SFTP)
rsync -e noisesh -a ./docs/ local:/tmp/docs-copy/
```

An unprivileged server serves only its own account and reads that
account's `~/.noisesh/authorized.toml`. More to try:
[port forwarding](docs/spec/README.md#52-direct_tcp-and-forwarded_tcp)
(`noisesh -N -L 8080:localhost:80 local`), the
[agent](docs/agent.md) and `GIT_SSH_COMMAND=noisesh git clone ...`.

## Map

- [`cmd/noisesh`](cmd/noisesh): the client, with ssh's flag subset and `noisesh file`.
- [`cmd/noiseshd`](cmd/noiseshd): the server; `noiseshd host-line` prints what clients pin.
- [`cmd/noisesh-agent`](cmd/noisesh-agent): the identity key agent ([docs/agent.md](docs/agent.md)).
- [`cmd/noisesh-keygen`](cmd/noisesh-keygen): key files, protocol files, known hosts.
- [`protocol`](protocol): a `[protocol]` table to its Noise protocol string and back.
- [`noise`](noise): the XX and pqXX handshakes over nyquist, and per-stream keys.
- [`transport`](transport): the transport interfaces and `quic`, `tcp`, `socks`, `pigeonhole`.
- [`mux`](mux): channel multiplexing, `inbandmux` and `nativemux`, and the send clock.
- [`conn`](conn): dial and accept: handshake, known hosts, authorized keys.
- [`fingerprint`](fingerprint): a key fingerprint as an identicon and a word phrase, for people to compare.
- [`session`](session): exec and shell sessions.
- [`forward`](forward): `-L`, `-R` and `-D` port forwarding.
- [`filemode`](filemode): the file transfer protocol and its client and server.
- [`master`](master): the connection master.
- [`privsep`](privsep): the server's roles (broker, key, transport, session) and their IPC.
- [`sandbox`](sandbox): Capsicum, Landlock and pledge confinement ([docs/sandbox.md](docs/sandbox.md)).
- [`agent`](agent), [`keyfile`](keyfile), [`config`](config), [`sshcompat`](sshcompat), [`term`](term), [`frame`](frame), [`channel`](channel): the agent protocol, key files, config files, ssh flags, terminals, frames, channel types.
- [`thinclient`](thinclient): a kpclientd client for the experimental pigeonhole transport ([docs/pigeonhole.md](docs/pigeonhole.md)).
- [`e2e`](e2e): end-to-end tests of the built binaries.
- [`models`](models/README.md): TLA+ models of the concurrency structure.
- [`packaging/freebsd`](packaging/freebsd/README.md): the FreeBSD port and rc.d script.
- [`completions`](completions): bash, zsh and fish completions.

## Documentation

- [docs/spec/README.md](docs/spec/README.md): the wire and on-disk specification, with CDDL and test vectors.
- [docs/PLAN.md](docs/PLAN.md): the design and its decisions; [docs/research/](docs/research) is the research behind it.
- [docs/agent.md](docs/agent.md), [docs/sandbox.md](docs/sandbox.md), [docs/pigeonhole.md](docs/pigeonhole.md): using the agent, the sandbox policy, and the experimental mixnet transport.

## Status and compatibility

Pre-alpha: phase 5c of [the plan](docs/PLAN.md) is done. Every feature
above works end to end; nothing has had a security review.

- **Platforms:** Linux, FreeBSD and the other BSDs, and macOS. Not Windows.
- **Interoperates with:** nothing yet. Rust and Lean implementations are
  planned and will be checked against this one with shared test vectors
  and interop tests.
- **Test vectors:** key files (`keyfile/testdata`), XX handshake
  transcripts and per-stream keys (`noise/testdata`), frame and hello
  encodings (`docs/spec/README.md`), file mode (`filemode/testdata`).
  pqXX transcripts have none yet: they need deterministic encapsulation in
  hpqc and nyquist.
- **Dependencies:** hpqc (a pre-release commit), nyquist v0.0.13,
  quic-go v0.66.0, creack/pty, go-landlock and charmbracelet/x/ansi. The
  pigeonhole transport talks to kpclientd at katzenpost v0.0.113's wire
  protocol and is built only with `-tags pigeonhole`.
- **Known limitations:** host keys have no passphrase; forwards do not go
  through a running connection master; the session role, which runs as
  the user, is not sandboxed.

## Testing

```sh
make test                         # go test ./..., including e2e
make vet fmt-check lint
go test -tags pigeonhole ./...    # with the experimental pigeonhole transport
```

CI runs the tests on Ubuntu, macOS and FreeBSD, and checks the TLA+
models with TLC.

## Contributing

Open a pull request against `main`; CI must pass. A change to code a
TLA+ model covers must update the model or say why not
([models/README.md](models/README.md)).

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
