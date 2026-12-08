# noiseshell_go

This README is for a contributor who wants to build the repository and
follow the design as it is implemented. Operators and users have nothing to
run yet.

noiseshell_go is the Go reference implementation of noisesh, a remote shell
and file transfer suite whose only security layer is a Noise or PQ Noise
handshake instantiated from [hpqc](https://github.com/katzenpost/hpqc)
primitives named in a config file, carried over QUIC, TCP or SOCKS, with
sshd-style privilege separation on the server and `ssh`-compatible flags for
rsync and git.

## Is it for you?

Not yet for anything but reading and contributing. Phase 1 defines the
protocol: key files, protocol instances, the Noise and PQ Noise handshake,
per-stream keys and the in-band multiplexer are implemented and vectored,
and `noisesh-keygen` works. There is no transport and no networking in
this tree: nothing connects to anything yet. It does not
implement the SSH protocol or SFTP, its config files are not OpenSSH's, and
it has had no security review. If you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

## Fastest path

Requires Go 1.27 and a C compiler (hpqc's CTIDH legs are cgo). The first
build compiles hpqc and takes a few minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
make build
./bin/noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/id --no-passphrase
./bin/noisesh-keygen key fingerprint /tmp/id
./bin/noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/pq.toml
./bin/noisesh-keygen protocol show /tmp/pq.toml   # Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b
./bin/noisesh -G -p 2222 user@example.net   # prints the resolved config, exits 0
make test
```

On FreeBSD `make` (bmake) and `gmake` both work; the Makefile avoids
GNU-only syntax.

## Map

- `cmd/noisesh` — client; ssh flag subset parsed, `-G` implemented, connecting not yet.
- `cmd/noiseshd` — server; `--config`, hidden `--role key|transport|session` dispatch, stub.
- `cmd/noisesh-agent` — identity key agent; stub.
- `cmd/noisesh-keygen` — `key new|pub|passwd|fingerprint` and `protocol show|import|new` implemented; `host add` stub.
- `protocol` — `[protocol]` table to canonical Noise string and back, validated against hpqc registries.
- `noise` — XX / pqXX handshake from an instance via nyquist, Session, CipherState, per-stream keys; delegated static keys.
- `frame` — CBOR frame types, deterministic encoder, strict decoder.
- `transport` — `Conn`, `Dialer`, `Listener`, `Multiplexed`, `Stream`, `Caps`; registry; `quic`, `tcp`, `socks` stubs.
- `mux` — `Mux`, `Channel`, `Incoming` interfaces and the send clock; `inbandmux` implemented (records, coalescer, credit windows, half-close); `nativemux` stub.
- `channel` — channel types, typed request bodies, type registry (session and file stubs).
- `config` — TOML structs, strict decoding, XDG paths.
- `sshcompat` — ssh command-line parsing and `-G` output.
- `keyfile` — Argon2id + XChaCha20-Poly1305 key files, hpqc public key PEM, fingerprints.
- `agent` — key backend interfaces and the in-process softkey backend.
- `privsep`, `sandbox`, `term` — responsibilities and constants, stubs.
- `internal/cli`, `internal/version` — shared cobra root and version string.
- `docs/PLAN.md` — the design; `docs/research/` — the research behind it; `docs/spec/` — the wire and on-disk specification with CDDL and vectors.
- `completions/` — generated bash, zsh and fish completions (`make completions`).

## Documentation

The design is [docs/PLAN.md](docs/PLAN.md). The wire and on-disk
specification, with CDDL and test vectors as they appear, is
[docs/spec/README.md](docs/spec/README.md).

## Status

Pre-alpha, phase 1 of the plan in `docs/PLAN.md`: protocol defined, no
networking. Depends on hpqc v0.0.96 and nyquist v0.0.13. No security
review. Interoperates with: nothing yet (no other implementation exists).
Test vectors: key files (`keyfile/testdata`), XX handshake
transcripts and per-stream keys (`noise/testdata`), frame
encodings (`docs/spec/README.md` section 4). Known limitation: pqXX
transcripts cannot be vectored until hpqc offers seeded encapsulation.

## Testing

```sh
make test      # go test ./...
make vet       # go vet ./...
make fmt-check # gofmt
make lint      # golangci-lint if installed, otherwise skipped
```

CI runs the same on Ubuntu, macOS and FreeBSD (`.github/workflows/go.yml`).

## Contributing

Open a pull request against `main`; CI must pass. Policy numbers and
strings are named constants, one `consts.go` per package.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
