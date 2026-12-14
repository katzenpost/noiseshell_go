# noiseshell_go

[![Go tests](https://github.com/katzenpost/noiseshell_go/actions/workflows/go.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/go.yml)
[![Packages](https://github.com/katzenpost/noiseshell_go/actions/workflows/packages.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/packages.yml)
[![TLA+ models](https://github.com/katzenpost/noiseshell_go/actions/workflows/models.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/models.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/katzenpost/noiseshell_go.svg)](https://pkg.go.dev/github.com/katzenpost/noiseshell_go)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

noiseshell_go is a remote shell and file transfer tool that you use like
ssh. Its only security layer is a Noise handshake (`XX`) or a
post-quantum Noise handshake (`pqXX`), and a config file names the
[hpqc](https://github.com/katzenpost/hpqc) primitives the handshake uses.

This README is for people who already use ssh and want to try noisesh.
It is also for contributors to this repository and to the other
implementations of the same protocol.

## Is it for you?

It gives you four programs: `noisesh`, `noiseshd`, `noisesh-agent` and
`noisesh-keygen`. With them you get:

- exec and interactive shell sessions;
- file transfer;
- `-L`, `-R` and `-D` port forwarding;
- a connection master that concurrent invocations share;
- the subset of `ssh` flags that rsync and git use.

The transports are QUIC, TCP and SOCKS (for Tor). The server is
privilege-separated like sshd, and each role is sandboxed where the
platform allows. On a terminal, the client predicts local echo and moves
between networks the way mosh does. A terminal that speaks
[OSC 7577](https://www.superlogical.com/rex/docs/build/program-resume)
reconnects an interactive session after the terminal restarts.

It does not speak the SSH protocol or SFTP. It does not read OpenSSH
config files, and it does not forward the agent. It is pre-alpha and has
had no security review. If you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

## Quick start

This builds from source and runs a server and a client as your own user
on one machine. It needs Go 1.27 and a C compiler, because hpqc's CTIDH
code uses cgo. The first build takes a few minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build                        # bin/noisesh, bin/noiseshd, ...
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
cat >> ~/.noisesh/authorized.toml <<'EOT'
[[key]]
file = "keys/id_mlkem768-x25519.pub"
EOT
cat >> ~/.noisesh/config.toml <<'EOT'
[[host]]
name     = "local"
address  = "127.0.0.1:7447"
protocol = "pq"
EOT

noisesh local uname -a                       # one command, over pqXX
noisesh file put README.md local:README.copy  # into your home directory
```

A server run as your own user, as here, serves only your account and
reads your `~/.noisesh/authorized.toml`.

To set up a real server and a laptop, follow
[docs/setup.md](docs/setup.md). It covers Debian and Ubuntu, Arch,
FreeBSD and NixOS servers, and keys with passphrases. The
[agent](docs/agent.md) asks for your passphrase once per login instead
of once per connection.

## Map

- [`cmd/noisesh`](cmd/noisesh): the client, with ssh's flag subset and `noisesh file`.
- [`cmd/noiseshd`](cmd/noiseshd): the server; `noiseshd host-line` prints what clients pin.
- [`cmd/noisesh-agent`](cmd/noisesh-agent): the identity key agent ([docs/agent.md](docs/agent.md)).
- [`cmd/noisesh-keygen`](cmd/noisesh-keygen): key files, protocol files, known hosts.
- [`protocol`](protocol): turns a `[protocol]` table into a Noise protocol string, and back.
- [`noise`](noise): the XX and pqXX handshakes over nyquist, and per-stream keys.
- [`transport`](transport): the transport interfaces and `quic`, `tcp`, `socks`, `pigeonhole`.
- [`mux`](mux): channel multiplexing, `inbandmux` and `nativemux`, and the send clock.
- [`conn`](conn): dial and accept: handshake, known hosts, authorized keys. [`ExampleDial`](https://pkg.go.dev/github.com/katzenpost/noiseshell_go/conn#example-Dial) uses the packages as a library.
- [`session`](session), [`sessionfsm`](sessionfsm), [`chanfsm`](chanfsm): exec and shell sessions, and the session and channel state machines.
- [`forward`](forward): `-L`, `-R` and `-D` port forwarding.
- [`filemode`](filemode): the file transfer protocol and its client and server.
- [`master`](master), [`unixsock`](unixsock): the connection master and the unix sockets it and the agent listen on.
- [`predict`](predict): predictive local echo.
- [`osc7577`](osc7577): OSC 7577 resume reports, so a terminal reconnects a shell after it restarts.
- [`privsep`](privsep): the server's roles (broker, key, transport, session) and their IPC.
- [`sandbox`](sandbox): Capsicum, Landlock and pledge confinement ([docs/sandbox.md](docs/sandbox.md)).
- [`fingerprint`](fingerprint): a key fingerprint as an identicon and a word phrase, for people to compare.
- [`agent`](agent), [`keyfile`](keyfile), [`config`](config), [`sshcompat`](sshcompat), [`term`](term), [`frame`](frame), [`channel`](channel): the agent protocol, key files, config files, ssh flags, terminals, frames, channel types.
- [`e2e`](e2e): end-to-end tests of the built binaries.
- [`models`](models/README.md): TLA+ models of the concurrency structure.
- [`packaging`](packaging): the Debian and Arch packages ([`linux`](packaging/linux)), the [FreeBSD port](packaging/freebsd/README.md) and the [Nix](packaging/nix) module.
- [`completions`](completions): bash, zsh and fish completions.

## Documentation

- [docs/setup.md](docs/setup.md): a server and a laptop, on each supported system.
- [docs/spec/README.md](docs/spec/README.md): the wire and on-disk specification, with CDDL and test vectors.
- [docs/PLAN.md](docs/PLAN.md): the design and its decisions; [docs/research/](docs/research) holds the research behind it.
- [docs/agent.md](docs/agent.md), [docs/sandbox.md](docs/sandbox.md), [docs/pigeonhole.md](docs/pigeonhole.md): the agent, the sandbox policy, and the experimental mixnet transport.

## Status and compatibility

Pre-alpha. Phases 0 to 5 of [the plan](docs/PLAN.md#10-phases), the MVP,
are done; phase 6, the spec freeze, is not. Everything listed under
[Is it for you?](#is-it-for-you) works end to end. None of it has had
a security review. No release has been published yet.

- **Platforms:** Linux, FreeBSD and the other BSDs, and macOS. Not Windows.
- **Handshakes:** `kind = "pqnoise"` selects `pqXX` over a KEM from hpqc;
  `kind = "noise"` selects `XX`. The Debian and Arch packages generate a
  `pqXX` host key, for `X448-CTIDH1024-sntrup761-HQC256` by default.
- **Interoperates with:**
  [noiseshell_rust](https://github.com/katzenpost/noiseshell_rust), in
  both directions. Its `interop/` scripts run live Go–Rust `pqXX` and
  `XX` handshakes in both roles. They also run this repository's
  end-to-end scenarios over quic, tcp and socks, with a Go server and a
  Rust client and the other way round. They cover the agent, file mode,
  forwarding, key files and the privilege-separation messages too. Its
  README lists which noiseshell_go commit each script was last run
  against.
- **Test vectors:**
  - key files: `keyfile/testdata`;
  - handshakes and per-stream keys: `noise/testdata/handshake.json`.
    It holds full `XX` transcripts, and a
    `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b` entry with its static
    keys and prologue. A full `pqXX` transcript needs deterministic
    encapsulation in hpqc and nyquist;
  - frame and hello encodings: [docs/spec/README.md](docs/spec/README.md#8-test-vectors);
  - file mode: `filemode/testdata`;
  - channel frame sequences: `testdata/interop`.

  noiseshell_rust checks itself against these vectors; its
  `testdata/README.md` records where each one came from.
- **Dependencies:** hpqc (a pre-release commit), nyquist v0.0.13,
  quic-go v0.66.0, creack/pty, go-landlock and charmbracelet/x/ansi. The
  pigeonhole transport is built only with `-tags pigeonhole`. It runs on
  pigeonhole_protocols' Go service framework (a pinned commit) and uses
  katzenpost v0.0.113's thin client to kpclientd.
- **Known limitations:**
  - host keys have no passphrase;
  - forwards do not go through a running connection master;
  - the session role, which runs as the user, is not sandboxed.

## Testing

```sh
make test                           # go test ./..., including e2e
make vet fmt-check lint vulncheck   # lint is staticcheck, vulncheck is govulncheck
make test-pigeonhole                # with the experimental pigeonhole transport
```

CI runs the tests on Ubuntu, macOS and FreeBSD, and checks the TLA+
models with TLC.

## Contributing

Open a pull request against `main`; CI must pass. If a change touches
code that a TLA+ model covers, it must update the model or say why not
([models/README.md](models/README.md)).

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
