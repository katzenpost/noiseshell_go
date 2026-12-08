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

Not yet for anything but reading and contributing. Phase 0 is a scaffold:
the four binaries parse their command lines and the packages define
interfaces, constants, frame types and config structs. There is no
handshake, no transport and no networking in this tree. It does not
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
./bin/noisesh-keygen --version
./bin/noisesh -G -p 2222 user@example.net   # prints the resolved config, exits 0
make test
```

On FreeBSD `make` (bmake) and `gmake` both work; the Makefile avoids
GNU-only syntax.

## Map

- `cmd/noisesh` — client; ssh flag subset parsed, `-G` implemented, connecting not yet.
- `cmd/noiseshd` — server; `--config`, hidden `--role key|transport|session` dispatch, stub.
- `cmd/noisesh-agent` — identity key agent; stub.
- `cmd/noisesh-keygen` — `key new|pub|passwd|fingerprint`, `protocol show|import|new`, `host add`; stubs.
- `internal/protocol` — `[protocol]` table to canonical Noise string and back, validated against hpqc registries.
- `internal/frame` — CBOR frame types, deterministic encoder, strict decoder.
- `internal/transport` — `Conn`, `Dialer`, `Listener`, `Multiplexed`, `Stream`, `Caps`; registry; `quic`, `tcp`, `socks` stubs.
- `internal/mux` — `Mux` interface; `nativemux` and `inbandmux` stubs.
- `internal/channel` — channel layer; type and request names.
- `internal/config` — TOML structs, strict decoding, XDG paths.
- `internal/sshcompat` — ssh command-line parsing and `-G` output.
- `internal/keyfile`, `internal/agent`, `internal/privsep`, `internal/sandbox`, `internal/term` — responsibilities and constants, stubs.
- `internal/cli`, `internal/version` — shared cobra root and version string.
- `docs/PLAN.md` — the design; `docs/research/` — the research behind it; `docs/spec/` — specification skeleton.
- `completions/` — generated bash, zsh and fish completions (`make completions`).

## Documentation

The design is [docs/PLAN.md](docs/PLAN.md). The wire and on-disk
specification, with CDDL and test vectors as they appear, is
[docs/spec/README.md](docs/spec/README.md).

## Status

Pre-alpha, phase 0 of the plan in `docs/PLAN.md`. No protocol is
implemented and nothing on the wire is defined yet. No security review.
Interoperates with: nothing yet. Test vectors: none yet.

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
