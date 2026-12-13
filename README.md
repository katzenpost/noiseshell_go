# noiseshell_go

[![Go tests](https://github.com/katzenpost/noiseshell_go/actions/workflows/go.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/go.yml)
[![Packages](https://github.com/katzenpost/noiseshell_go/actions/workflows/packages.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/packages.yml)
[![TLA+ models](https://github.com/katzenpost/noiseshell_go/actions/workflows/models.yml/badge.svg)](https://github.com/katzenpost/noiseshell_go/actions/workflows/models.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/katzenpost/noiseshell_go.svg)](https://pkg.go.dev/github.com/katzenpost/noiseshell_go)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

noiseshell_go is a remote shell and file transfer suite, an OpenSSH
replacement whose only security layer is a Noise or post-quantum Noise
handshake built from [hpqc](https://github.com/katzenpost/hpqc) primitives
named in a config file.

This README is for people who want a noisesh connection from their
laptop to a Linux server they already reach with ssh. Contributors will
find the build and the design under [Building](#building) and
[Documentation](#documentation).

## Is it for you?

It gives you `noisesh`, `noiseshd`, `noisesh-agent` and `noisesh-keygen`:
exec and interactive shell sessions, file transfer, `-L`/`-R`/`-D` port
forwarding, a connection master shared by concurrent invocations, and the
`ssh` flag subset that rsync and git use. Transports are QUIC, TCP and
SOCKS (for Tor). The server is privilege-separated like sshd, each role
sandboxed where the platform allows. On a terminal, the client predicts
local echo and roams across networks the way mosh does, and a terminal
that speaks [OSC 7577](https://www.superlogical.com/rex/docs/build/program-resume)
reconnects an interactive session after it restarts.

It does not speak the SSH protocol or SFTP, does not read OpenSSH config
files, and does not forward the agent. It is pre-alpha and has had no
security review: if you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

## Quick start

You need a Debian or Ubuntu server you can `ssh myserver` into and use
sudo on, and a Linux laptop. Other systems and other ways to do this are
in [docs/setup.md](docs/setup.md). Below, `203.0.113.7` stands for your
server's address.

**On the server** (in an ssh session):

```sh
# 1. Install the package.
curl -LO https://github.com/katzenpost/noiseshell_go/releases/latest/download/noiseshell_amd64.deb
sudo apt install ./noiseshell_amd64.deb

# 2. Start the server. The first start makes a host key and picks a port.
sudo systemctl enable --now noiseshd

# 3. Save the line clients use to pin the host key. Keep only the line
#    with your server's address in it.
sudo noiseshd host-line | grep 203.0.113.7 > myserver.hostline
cat myserver.hostline
```

The line starts with `noisesh://203.0.113.7:PORT/`. Open that TCP port
in the server's firewall, and in your hosting provider's firewall if it
has one (for example `sudo ufw allow PORT/tcp`).

**On the laptop:**

```sh
# 4. Install the same package (from the URL in step 1).
sudo apt install ./noiseshell_amd64.deb

# 5. Make your key. It asks for a passphrase.
noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256

# 6. Pin the server's host key.
scp myserver:myserver.hostline .
noisesh-keygen host add - --name myserver < myserver.hostline

# 7. Send your public key to the server.
ssh myserver mkdir -p .noisesh/keys
scp ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256.pub myserver:.noisesh/keys/laptop.pub
```

Step 6 pinned the host key in `~/.noisesh/known_hosts.toml` and wrote
the server's protocol to `~/.noisesh/myserver.toml`:

```toml
[protocol]
name = 'myserver'
kind = 'pqnoise'
kem = 'X448-CTIDH1024-sntrup761-HQC256'
cipher = 'ChaChaPoly'
hash = 'BLAKE2b'
```

8. On the laptop, add the server to `~/.noisesh/config.toml`, using
   the port from step 3:

   ```toml
   [[host]]
   name      = "myserver"
   address   = "203.0.113.7:PORT"
   transport = "tcp"
   protocol  = "myserver"           # ~/.noisesh/myserver.toml
   ```

9. On the server, authorize the key in `~/.noisesh/authorized.toml`:

   ```toml
   [[key]]
   file = "keys/laptop.pub"
   ```

10. Connect:

    ```sh
    noisesh myserver                  # a shell
    noisesh myserver uname -a         # one command
    noisesh file put notes.txt myserver:notes.txt
    rsync -e noisesh -a ./photos/ myserver:photos/
    ```

Set `user = "..."` in the `[[host]]` entry, or run
`noisesh alice@myserver`, if your account name on the server is
different. To type the passphrase once per login rather than for every
connection, use the [agent](docs/agent.md). Port forwarding works as
with ssh: `noisesh -N -L 8080:localhost:80 myserver`.

## Use it from Go

The packages are a library too. This runs one command over the same
files noisesh reads (the full program, with key loading, is
[`ExampleDial`](https://pkg.go.dev/github.com/katzenpost/noiseshell_go/conn#example-Dial)):

```go
c, err := conn.Dial(ctx, conn.DialOptions{
	Registry:   all.Registry(),          // quic, tcp, socks
	Host:       cfg.Resolve("myserver", 0),
	Protocol:   pf.Protocol,              // from ~/.noisesh/myserver.toml
	Identity:   identity,                 // agent.SoftKey of your decrypted key
	User:       "alice",
	KnownHosts: &conn.FileKnownHosts{Path: knownHostsPath},
	Policy:     conn.PolicyStrict,
})
if err != nil {
	log.Fatal(err)
}
defer c.Close()

code, err := session.Run(ctx, c.Mux,
	session.Request{Command: "uname -a"},
	session.Stdio{Stdout: os.Stdout, Stderr: os.Stderr}, nil)
```

## Building

You need Go 1.27 and a C compiler: hpqc's CTIDH code uses cgo.

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build                        # bin/noisesh, bin/noiseshd, ...
make linux-packages               # dist/*.deb and dist/*.pkg.tar.zst (needs nfpm)
```

[docs/setup.md](docs/setup.md#one-machine-from-source) runs a server and
a client on one machine from this build.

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
- [`osc7577`](osc7577): OSC 7577 resume reports, so a terminal reconnects a shell after it restarts.
- [`privsep`](privsep): the server's roles (broker, key, transport, session) and their IPC.
- [`sandbox`](sandbox): Capsicum, Landlock and pledge confinement ([docs/sandbox.md](docs/sandbox.md)).
- [`agent`](agent), [`keyfile`](keyfile), [`config`](config), [`sshcompat`](sshcompat), [`term`](term), [`frame`](frame), [`channel`](channel): the agent protocol, key files, config files, ssh flags, terminals, frames, channel types.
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
  pigeonhole transport, built only with `-tags pigeonhole`, runs on
  pigeonhole_protocols' Go service framework (a pinned commit) and
  katzenpost v0.0.113's thin client to kpclientd.
- **Known limitations:** host keys have no passphrase; forwards do not go
  through a running connection master; the session role, which runs as
  the user, is not sandboxed.

## Testing

```sh
make test                         # go test ./..., including e2e
make vet fmt-check lint vulncheck   # staticcheck, govulncheck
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
