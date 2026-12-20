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

This walks through a server and a client as your own user on one
machine, one step at a time. Each step is a few commands you can paste.
It needs Go 1.27 and a C compiler, because hpqc's CTIDH code uses cgo.

### Build

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build                        # bin/noisesh, bin/noiseshd, ...
export PATH=$PWD/bin:$PATH
```

The first build takes a few minutes.

### The server's host key

A server proves who it is with a long-term KEM key pair. This one uses
`X448-CTIDH1024-sntrup761-HQC256`, hpqc's hybrid of four KEMs; the
shared secret holds while any one of them does.

```sh
mkdir -p /tmp/srv
noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256 \
  --out /tmp/srv/host_key --no-passphrase
```

It writes `host_key` and `host_key.pub` and prints the key's fingerprint
(yours differs, here and below):

```
fingerprint: BLAKE2b:j6XjHaIjY74X... X448-CTIDH1024-sntrup761-HQC256
```

The server cannot unlock a host key with a passphrase yet, hence
`--no-passphrase`.

### A protocol file

A protocol file names the handshake: its kind, KEM, cipher and hash.

```sh
noisesh-keygen protocol new --kind pqnoise \
  --kem X448-CTIDH1024-sntrup761-HQC256 --name pq --out /tmp/srv/pq.toml
cat /tmp/srv/pq.toml
```

```toml
[protocol]
name = 'pq'
kind = 'pqnoise'
kem = 'X448-CTIDH1024-sntrup761-HQC256'
cipher = 'ChaChaPoly'
hash = 'BLAKE2b'
```

`kind = 'pqnoise'` means the `pqXX` pattern. The file stands for one
Noise protocol string, which both ends must agree on:

```sh
noisesh-keygen protocol show /tmp/srv/pq.toml
# Noise_pqXX_X448-CTIDH1024-sntrup761-HQC256_ChaChaPoly_BLAKE2b
```

### The server's config

The config names the host key and one listener: a transport, an
address and a protocol file.

```sh
cat > /tmp/srv/noiseshd.toml <<'EOT'
host_key = "/tmp/srv/host_key"
sandbox_allow_partial = ["transport-quic"]   # FreeBSD; on macOS: sandbox = "best-effort"
[[listener]]
transport = "quic"
listen    = "127.0.0.1:7447"
protocol  = "pq.toml"                        # relative to this file
EOT
```

Start the server in the background:

```sh
noiseshd --config /tmp/srv/noiseshd.toml &
```

It logs its listeners and host key, then spawns a key holder role and a
transport role, sandboxed where the platform allows:

```
quic 127.0.0.1:7447 protocol=pq
host key: BLAKE2b:j6XjHaIjY74X... X448-CTIDH1024-sntrup761-HQC256
```

### Your identity key

The client proves who you are with its own KEM key pair, in the same
scheme:

```sh
noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256 --no-passphrase
```

Without `--out` it goes to `~/.noisesh/keys/`, named after the scheme:

```
private key: ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256
public key:  ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256.pub
```

Leave out `--no-passphrase` and it asks for one.

### Pin the server's host key

The server publishes a host line: a `noisesh://` URL carrying its
address, protocol string and public key.

```sh
noiseshd host-line --config /tmp/srv/noiseshd.toml | cut -c1-40
# noisesh://127.0.0.1:7447/#key=ctAsIOjZZV
```

The line is about 12 kB, since the public key is large. Feed it to the
client on stdin:

```sh
noiseshd host-line --config /tmp/srv/noiseshd.toml | noisesh-keygen host add - --name pq
```

```
known host: 127.0.0.1:7447 BLAKE2b:j6XjHaIjY74X... X448-CTIDH1024-sntrup761-HQC256
protocol:   ~/.noisesh/pq.toml (Noise_pqXX_X448-CTIDH1024-sntrup761-HQC256_ChaChaPoly_BLAKE2b)
```

That pins the key in `~/.noisesh/known_hosts.toml` and writes the
protocol file as `~/.noisesh/pq.toml`, like ssh's known_hosts:

```sh
grep -E '^(address|scheme)' ~/.noisesh/known_hosts.toml
# address = '127.0.0.1:7447'
# scheme = 'X448-CTIDH1024-sntrup761-HQC256'
```

### Authorize your key

The server lets in only the keys listed in the account's
`~/.noisesh/authorized.toml`. Paths are relative to `~/.noisesh`.

```sh
cat >> ~/.noisesh/authorized.toml <<'EOT'
[[key]]
file = "keys/id_x448-ctidh1024-sntrup761-hqc256.pub"
EOT
```

A server run as your own user, as here, serves only your account.

### Name the host

A `[[host]]` entry gives the address a short name and picks the
protocol file by its name:

```sh
cat >> ~/.noisesh/config.toml <<'EOT'
[[host]]
name     = "local"
address  = "127.0.0.1:7447"
protocol = "pq"
EOT
```

### Connect

Run one command over `pqXX`:

```sh
noisesh local uname -a
```

With `-v` you see the handshake finish against the pinned key:

```sh
noisesh -v local true 2>&1 | grep -o 'msg="handshake complete".*'
# msg="handshake complete" host_key=BLAKE2b:j6XjHaIjY74X... protocol=pq
```

With no command you get an interactive shell, with local echo predicted
on a slow link:

```sh
noisesh local
```

Over QUIC the shell outlives a suspended laptop or a lost network, as
it does under mosh: the server keeps it waiting for up to a year, and the
client, back online, moves the connection to its new address and carries
on. To end a vanished client's session sooner, set `idle_timeout` on the
server's `[[listener]]`, for example `idle_timeout = "7d"`.

### Copy files

`noisesh file` copies files on a file channel of the same connection.
Remote paths are relative to your home directory.

```sh
noisesh file put README.md local:README.copy
noisesh file stat local:README.copy
noisesh file get local:README.copy /tmp/README.back
noisesh file rm local:README.copy
```

A transfer writes `<name>.noisesh-part` and renames it into place, so an
interrupted one resumes. `-r` copies a directory tree.

### Forward ports

`-L` works as in ssh. Here a one-line service on the server side is
reached through a local port:

```sh
echo hello | nc -l 127.0.0.1 8000 &
noisesh -N -L 8080:127.0.0.1:8000 local &
nc -N 127.0.0.1 8080              # prints hello
```

`-R` forwards the other way, and `-D` runs a SOCKS proxy:

```sh
noisesh -N -R 9000:127.0.0.1:8000 local &
noisesh -N -D 1080 local &        # SOCKS on 127.0.0.1:1080
```

### Use it from rsync and git

They call noisesh as they would call ssh:

```sh
rsync -a -e noisesh some-dir/ local:some-dir/
GIT_SSH_COMMAND=noisesh git clone local:/path/to/repo.git
```

### Keep the key in an agent

The agent holds your decrypted key, so a passphrase is asked for once
per login, not once per connection:

```sh
eval "$(noisesh-agent)"
noisesh-agent add ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256 --host 127.0.0.1:7447 --lifetime 1h
noisesh local echo via-agent      # the decapsulation runs in the agent
eval "$(noisesh-agent -k)"
```

[docs/agent.md](docs/agent.md) has the rest.

### Shell completion

The Linux packages install completions already. Otherwise each binary
(`noisesh`, `noiseshd`, `noisesh-agent`, `noisesh-keygen`) prints its own.
Bash needs the bash-completion package. For this shell only:

```sh
source <(noisesh completion bash)     # bash
source <(noisesh completion zsh)      # zsh
noisesh completion fish | source      # fish
```

To keep them, write a file for every binary once:

```sh
# bash
d=~/.local/share/bash-completion/completions; mkdir -p $d
for b in noisesh noiseshd noisesh-agent noisesh-keygen; do $b completion bash > $d/$b; done

# zsh: then add  fpath=(~/.zfunc $fpath); autoload -U compinit; compinit  to ~/.zshrc
mkdir -p ~/.zfunc
for b in noisesh noiseshd noisesh-agent noisesh-keygen; do $b completion zsh > ~/.zfunc/_$b; done

# fish
mkdir -p ~/.config/fish/completions
for b in noisesh noiseshd noisesh-agent noisesh-keygen; do $b completion fish > ~/.config/fish/completions/$b.fish; done
```

`noisesh completion --help` lists the other shells, such as PowerShell.

### Next

To set up a real server and a laptop, follow
[docs/setup.md](docs/setup.md). It covers Debian and Ubuntu, Arch,
FreeBSD and NixOS servers, and keys with passphrases.

## Root or your own user

noiseshd runs in one of two modes, decided by who starts it.

- **As root**, like sshd, it lets every account on the machine log in,
  and runs each session as that account. The cost is a root process
  facing the network. Privilege separation and the sandbox narrow that
  risk but do not remove it.
- **As your own user**, as in the quick start, it lets only your account
  log in, and nothing privileged faces the network. It keeps the same
  privilege separation and sandbox. You start it yourself, its port must
  be above 1024, and its files live in your home directory. On a
  machine only you log in to, this is the safer choice.

[docs/run-modes.md](docs/run-modes.md) sets up each mode on FreeBSD
and on Ubuntu:
[FreeBSD as root](docs/run-modes.md#freebsd-as-root) (the rc.d service),
[FreeBSD as your user](docs/run-modes.md#freebsd-as-your-own-user) (cron
and daemon(8)),
[Ubuntu as root](docs/run-modes.md#ubuntu-as-root) (the systemd unit) and
[Ubuntu as your user](docs/run-modes.md#ubuntu-as-your-own-user)
(`systemctl --user`).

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
- [docs/run-modes.md](docs/run-modes.md): running the server as root or as your own user, on FreeBSD and Ubuntu.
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
