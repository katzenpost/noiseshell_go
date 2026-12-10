# FreeBSD port

`security/noiseshell/` is a ports-tree-style port: copy (or symlink) it
into a ports tree or an overlay, or build it in place. It installs
`noisesh`, `noisesh-agent` and `noisesh-keygen` to `bin`, `noiseshd` to
`sbin`, the bash, zsh and fish completions, the `noiseshd` rc.d script, a
sample `noiseshd.toml` and the `noisesh` service account. The binaries
are linked with `config.SystemConfigDir=/usr/local/etc/noisesh`, so the
server's default `--config`, host key, protocols and `authorized.d` live
there rather than under `/etc`.

`UIDs` and `GIDs` here register the `noisesh` account (829, unassigned in
the ports tree) for an out-of-tree build; the port's Makefile adds them to
`UID_FILES`/`GID_FILES`. Upstreaming to the FreeBSD ports tree is a later
step: it needs a release tag (the port currently pins a pseudo-version of
`main`), an official uid/gid in `/usr/ports/UIDs` and `GIDs`, and a
maintainer.

## Installing and first start

Start the service the way sshd is started; it is off until enabled:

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
recommended with quic).

## Updating the source and distinfo

`GO_MODULE` names the module at a version proxy.golang.org serves. For a
commit `C` of `main`:

```sh
go list -m github.com/katzenpost/noiseshell_go@C   # prints the pseudo-version
```

Put that version after `@` in `GO_MODULE`, bump `PORTVERSION`, then
regenerate `distinfo` (it covers the module's `.mod` and `.zip`; the
dependencies are fetched by `go mod download` into `DISTDIR` and verified
against `go.sum`):

```sh
cd packaging/freebsd/security/noiseshell
make makesum
```

## Building in place, unprivileged

With `/usr/ports/Mk` present and `lang/go127` installed, everything up to
the package builds as an ordinary user when the writable directories are
redirected:

```sh
cd packaging/freebsd/security/noiseshell
export DISTDIR=/tmp/ns/distfiles WRKDIRPREFIX=/tmp/ns/wrk \
    PACKAGES=/tmp/ns/pkgs PORT_DBDIR=/tmp/ns/db BATCH=yes
make makesum stage check-plist package
```

The package lands in `$PACKAGES/All`; `pkg add` it as root.

## Building with poudriere

```sh
poudriere ports -c -p local -m null -M /usr/ports      # or an existing tree
cp -R packaging/freebsd/security/noiseshell /usr/ports/security/
cat packaging/freebsd/UIDs >> /usr/ports/UIDs           # until upstreamed
cat packaging/freebsd/GIDs >> /usr/ports/GIDs
poudriere bulk -j <jail> -p local security/noiseshell
```

poudriere fetches with network access and builds without it, which the
port supports: the Go dependencies are downloaded at fetch time.

## Service

`pkg info -D noiseshell` prints the first-run steps. In short: generate
the host key and a protocol file with `noisesh-keygen`, add a
`[[listener]]` on a random high port to `noiseshd.toml` (the rc.d script
refuses to start a config without one, as noiseshd does), then
`sysrc noiseshd_enable=YES` and `service noiseshd start`. noiseshd runs
under daemon(8), which writes `noiseshd_pidfile` and sends its log,
including the host line to publish, to syslog.

The rc.d variables are documented at the top of
`files/noiseshd.in`: `noiseshd_enable`, `noiseshd_config` (default
`/usr/local/etc/noisesh/noiseshd.toml`), `noiseshd_flags`,
`noiseshd_pidfile`, `noiseshd_syslog_tag`, and the jail knobs.

### Jail

With `noiseshd_jail_enable=YES` the script starts noiseshd inside a fresh,
non-persistent jail (`jail -c ... command=noiseshd ...`) and stops it by
removing the jail (`jail -r`), which kills every process in it. The
defaults share the host's file system (`noiseshd_jail_path=/`) and
addresses (`ip4=inherit`, `ip6=inherit`): sessions still find accounts,
homes and shells, while the daemon and its children lose sight of host
processes, kernel state and raw sockets, and root in the jail is not root
on the host. `noiseshd_jail_name`, `noiseshd_jail_hostname`,
`noiseshd_jail_ip4`, `noiseshd_jail_ip6` and `noiseshd_jail_params` (any
further jail(8) parameters) adjust it.

It is off by default for now but recommended, especially with a QUIC
listener: Capsicum capability mode forbids the `sendto` a UDP server
needs, so a QUIC transport role is confined only by per-descriptor
rights, while a TCP transport enters capability mode.

## What was tested

On FreeBSD 15.2 (amd64): `make makesum stage check-plist package` as an
unprivileged user, with the binaries' `--help` showing the
`/usr/local/etc/noisesh` default; the generated rc.d script run directly
(`onestart`, `onestatus`, `onestop`, and the refusal of a config without a
listener) against an unprivileged noiseshd on loopback. The jail mode was
checked with `sh -n` and the composed command line (`rc_debug=YES`), not
started, as that needs root.
