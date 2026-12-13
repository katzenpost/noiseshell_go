# Pigeonhole transport (experimental)

`transport = "pigeonhole"` carries connections over the Katzenpost mixnet
(spec section 13), reached through a local `kpclientd` (whose socket the
entry names with `daemon`). noiseshd runs as a Pigeonhole service on
[pigeonhole_protocols](https://github.com/katzenpost/pigeonhole_protocols)'
service framework, and noisesh reaches it by its service id, through the
mixnet's service directories and voucher routers. It is optional and
experimental, and built only on request:

```sh
go build -tags pigeonhole ./cmd/...      # default builds neither include nor link it
```

A default build that meets `transport = "pigeonhole"` stops with an error
naming the tag. The mixnet must run katzenpost's voucher router and
service directory plugins (the `voucher_router` and `service_directory`
capabilities in its PKI).

## Serving

Give the listener a state directory, which holds one directory per
listener label with the service's key and the framework's database:

```toml
[[listener]]
transport = "pigeonhole"
listen    = "main"
protocol  = "/etc/noisesh/pq-default.toml"
daemon    = "/var/run/kpclientd.sock"
state_dir = "/var/db/noisesh/pigeonhole"
```

The address clients dial is the service id, the hash of the service's
public key. The key is generated on first use; print the address with

```sh
noiseshd pigeonhole id        # pigeonhole:<64 hex digits>; needs no kpclientd
```

noiseshd prints it at startup too. Running, it links with every voucher
router and advertises itself in every service directory; the id is
public, and the Noise host key and authorized keys decide who logs in.
Keep `state_dir/main` as you keep the host key: it is the service's
identity, and a new key is a new address.

## Connecting

```toml
[[host]]
name      = "hidden"
address   = "pigeonhole:3f1c...e2a9"   # what noiseshd pigeonhole id printed
transport = "pigeonhole"
daemon    = "/var/run/kpclientd.sock"
```

A client keeps no state: each connection looks the service up in the
directories, routes a fresh contact voucher to it through one of its
routers, and is a session of its own. Read the caveats before using it:

- **Latency.** One box write or read is about 25 s across the mixnet
  (research/05), so `Caps().RTTHint` is 30 s, timers stretch to match, and
  the send clock batches up to 15 s of output per record (PLAN 3.3a).
  Connecting takes several round trips (lookup, route, induct) before the
  handshake, and a pqXX handshake takes minutes more. An interactive shell
  is unrealistic; `noisesh host command` and `noisesh file` are the use
  cases.
- **Directories and routers.** A client reaches only a service a
  directory lists with a router the PKI also lists. A directory can
  withhold a service but cannot redirect a connection: a descriptor for
  another key is refused, and the voucher is sealed to the service's key.
  The router a client uses learns which service it reaches.
- **Privilege separation.** The transport role opens the listener (the
  thin client, the key and the database) before its sandbox, but the
  framework writes its database while it runs, which the Linux sandbox
  forbids: run a pigeonhole listener with `--no-privsep`, or with
  `NOISESH_NO_SANDBOX=1` and `sandbox = "best-effort"` in `noiseshd.toml`
  (under the default `required` both are startup errors).
- **Dependency.** The framework is
  `github.com/katzenpost/pigeonhole_protocols/go`, pinned to a commit in
  go.mod, over katzenpost v0.0.113's `pigeonservice` packages and its Go
  thin client (`client/thin`); the daemon protocol is pre-1.0 and
  unversioned, so the pins move only with a tested kpclientd release. With
  the tag, `noisesh` links 573 packages in 71 modules (19.9 MiB stripped,
  FreeBSD amd64), against 381 in 31 (11.5 MiB) without. Default builds
  are unaffected.

## Testing

`go test -tags pigeonhole ./...` runs the transport over katzenpost's
in-memory mixnet (`pigeonservice/common/phtest`) with the framework's
voucher routers and service directory in the test process, as the
framework's own tests do, and the thin client against an in-process fake
kpclientd (`internal/thintest`). Two opt-in tests go through a real client
daemon: each starts a service and a client with thin clients of their
own and runs the Noise handshake and a channel echo over a session reached
by service id.

```sh
# katzenpost's localnet in the test process: a real kpclientd, courier,
# storage replicas, voucher router and service directory, as
# pigeonhole_protocols' interop suite (docs/testing.md) builds it; about 4 minutes
NOISESH_TEST_LOCALNET=1 go test -tags pigeonhole -run TestLocalnet -timeout 30m -v ./transport/pigeonhole/

# a running kpclientd on a mixnet whose service nodes run the voucher
# router and service directory plugins (the docker testnet); much longer
NOISESH_TEST_KPCLIENTD=/path/to/kpclientd.sock go test -tags pigeonhole -run TestLiveKPClientd -timeout 60m -v ./transport/pigeonhole/
```
