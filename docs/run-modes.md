# Running noiseshd as root or as your own user

noiseshd runs in one of two modes, chosen by who starts it:

- **As root** it serves every account on the machine, as sshd does.
  Anyone with an authorized key can log in, and each session runs as
  that person's account.
- **As your own user** it serves only your account. A client that asks
  for any other account is refused. Nothing that runs as root faces the
  network.

This page sets up each mode on FreeBSD and on Ubuntu Linux:

- [FreeBSD, as root](#freebsd-as-root)
- [FreeBSD, as your own user](#freebsd-as-your-own-user)
- [Ubuntu, as root](#ubuntu-as-root)
- [Ubuntu, as your own user](#ubuntu-as-your-own-user)

The [client side](#the-client-the-same-for-all-four) is the same for all
four. Below, `203.0.113.7` stands for your server's address and
`myserver` for the name you give it on your laptop.

## Which one to choose

Run it **as root** when more than one account on the machine should be
able to log in. The cost is a root process facing the network. The
server is privilege-separated: a transport role runs every handshake,
a key role holds the host key, and both are sandboxed (Capsicum on
FreeBSD, Landlock on Linux). Only after a client has proved its key does
the root supervisor start a session as that client's account. That
narrows the risk but does not remove it. The supervisor stays root, and
today the key and transport roles run as root too, held in only by their
sandbox. A bug that gets out of the sandbox gets root. noiseshell has
had no security review.

Run it **as your own user** when you are the only one who logs in, or
when you have no root on the machine. The server is
privilege-separated and sandboxed the same way. The worst a bug can then
do is what your account can already do. This is the safer choice for a
single-user machine. In exchange, you start it yourself (cron,
`systemctl --user`), it must listen on a port above 1024, and its files
live under your home directory.

|                   | as root                                                         | as your own user                         |
|-------------------|-----------------------------------------------------------------|------------------------------------------|
| who can log in    | every account with an authorized key                            | only the account running noiseshd        |
| runs as root      | the supervisor, the key and transport roles                     | nothing                                  |
| config, host key, protocol file | `/usr/local/etc/noisesh/` (FreeBSD), `/etc/noisesh/` (Ubuntu) | a directory you choose; here `~/.noisesh/server/` |
| authorized keys   | `authorized.d/<user>.toml` in that directory if it exists, else the account's `~/.noisesh/authorized.toml` | your `~/.noisesh/authorized.toml` only |
| port              | any; the packages pick a random one in 20000–60000              | above 1024; the recipes below pick one the same way |
| started by        | rc.d (FreeBSD) or systemd (Ubuntu)                              | you: cron `@reboot` or `systemctl --user` |
| logs              | syslog (FreeBSD), the journal (Ubuntu)                          | a file, or `journalctl --user`           |

Both modes read the same files in the same formats: `noiseshd.toml`, a
host key, a protocol file and `authorized.toml`. Only their locations
differ. `noiseshd host-line` and `noiseshd fingerprint` read the
default config, the root one, unless you pass `--config`, so in user
mode always pass it.

### Do not lock yourself out

Stopping or restarting noiseshd ends every session it started,
including the one you are typing in. Each session dies with the server.
If noisesh is your only way into the machine, `service noiseshd stop`
or `systemctl stop noiseshd` cuts you off until someone reaches the
console. Keep ssh or a console open while you change the root service,
and restart it rather than stop it. A restart still ends your session,
but you can reconnect once the server is back.

## FreeBSD, as root

This uses the package from [`packaging/freebsd`](../packaging/freebsd/README.md).
Build it there, since no release is published yet. It installs
`noiseshd` to `/usr/local/sbin`, the `noiseshd` rc.d script, and keeps
its files in `/usr/local/etc/noisesh`.

```sh
# As root on the server.
pkg add ./noiseshell-*.pkg

# Optional, before the first start: the port and the host key's KEM.
sysrc noiseshd_port=41234
sysrc noiseshd_kem=X448-CTIDH1024-sntrup761-HQC256   # the default

# Recommended: run the daemon in a throwaway jail.
sysrc noiseshd_jail_enable=YES

sysrc noiseshd_enable=YES
service noiseshd start
```

The first start creates whatever is missing in `/usr/local/etc/noisesh`:
`host_key` and `host_key.pub`, the protocol file `pq.toml`, and
`noiseshd.toml` with one tcp listener on `noiseshd_port` or a random port
in 20000–60000. It never touches files that already exist. The log goes
to syslog under the tag `noiseshd`:

```sh
grep '^listen' /usr/local/etc/noisesh/noiseshd.toml   # the port to open in your firewall
grep noiseshd /var/log/messages | tail
```

The listener is tcp because Capsicum confines a tcp transport role
fully. To serve QUIC as well, add a second listener and acknowledge that
Capsicum confines a QUIC transport only partially. That is one more reason
for the jail:

```toml
# /usr/local/etc/noisesh/noiseshd.toml
sandbox_allow_partial = ["transport-quic"]

[[listener]]
transport = "quic"
listen    = "0.0.0.0:41235"
protocol  = "/usr/local/etc/noisesh/pq.toml"
```

Put `sandbox_allow_partial` above the first `[[listener]]`, since TOML
reads any key after a table header as part of that table. Then
`service noiseshd restart` (see [above](#do-not-lock-yourself-out)).

Each user authorizes their own keys in `~/.noisesh/authorized.toml`. Paths
there are relative to `~/.noisesh`:

```toml
[[key]]
file = "keys/laptop.pub"
```

root can instead manage an account's keys in
`/usr/local/etc/noisesh/authorized.d/<user>.toml`, in the same format.
When that file exists, the user's own file is not read.

To pin the host key, print the host line on the server. Reading the host
key needs root. If the server has several addresses, there is one line
for each, so keep yours:

```sh
noiseshd host-line | grep 203.0.113.7 > /tmp/myserver.hostline
```

Then [set up the client](#the-client-the-same-for-all-four).

## FreeBSD, as your own user

You need the binaries but not root. If an administrator installed the
package, use `/usr/local/sbin/noiseshd` and leave the rc.d service
disabled. Otherwise, build them as in the [quick start](../README.md#build)
and copy `bin/*` to `~/bin`. Then use `~/bin/noiseshd` wherever this
section says `/usr/local/sbin/noiseshd`.

Make a host key, a protocol file and a config under `~/.noisesh/server`:

```sh
mkdir -p ~/.noisesh/server
noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256 \
  --out ~/.noisesh/server/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem X448-CTIDH1024-sntrup761-HQC256 \
  --name pq --out ~/.noisesh/server/pq.toml

port=$(jot -r 1 20000 60000)
cat > ~/.noisesh/server/noiseshd.toml <<EOT
host_key = "$HOME/.noisesh/server/host_key"
[[listener]]
transport = "tcp"
listen    = "tcp:0.0.0.0:$port"
protocol  = "pq.toml"
EOT
grep '^listen' ~/.noisesh/server/noiseshd.toml     # the port to open in your firewall
```

`host_key` must be an absolute path. noiseshd does not expand `~`. A
relative `protocol` is relative to the config file. FreeBSD keeps
ports below 1024 for root (`net.inet.ip.portrange.reservedhigh`), so an
unprivileged server cannot use them. A tcp listener needs no sandbox
settings. For a QUIC listener, add
`sandbox_allow_partial = ["transport-quic"]` above the `[[listener]]`, as
in the root section. Without it, noiseshd refuses to start.

Start it under daemon(8), which restarts it if it exits (`-r`), records
its own pid (`-P`) and writes the log to a file (`-o`):

```sh
/usr/sbin/daemon -r -P ~/.noisesh/server/noiseshd.pid -o ~/.noisesh/server/noiseshd.log \
  /usr/local/sbin/noiseshd --config ~/.noisesh/server/noiseshd.toml
cat ~/.noisesh/server/noiseshd.log
```

The log shows both roles in Capsicum capability mode, with no root
involved:

```
msg="sandbox status" role=key mechanism=capsicum mode=full ...
msg="sandbox status" role=transport mechanism=capsicum mode=full ...
```

To start it at boot, add the same command to your crontab:

```sh
( crontab -l 2>/dev/null
  echo '@reboot /usr/sbin/daemon -r -P $HOME/.noisesh/server/noiseshd.pid -o $HOME/.noisesh/server/noiseshd.log /usr/local/sbin/noiseshd --config $HOME/.noisesh/server/noiseshd.toml'
) | crontab -
```

cron sets `$HOME` and runs the line with `/bin/sh`. To stop the server,
`kill $(cat ~/.noisesh/server/noiseshd.pid)` stops daemon(8) and
noiseshd with it. Without daemon(8),
`@reboot /usr/local/sbin/noiseshd --config $HOME/.noisesh/server/noiseshd.toml >>$HOME/.noisesh/server/noiseshd.log 2>&1`
also works, but nothing restarts the server if it exits.

Authorize your keys in `~/.noisesh/authorized.toml`, as in the root
section. That is the only file this server reads. `authorized.d` is
not consulted.

To pin the host key, print the host line, passing the config:

```sh
noiseshd host-line --config ~/.noisesh/server/noiseshd.toml | grep 203.0.113.7 > /tmp/myserver.hostline
```

Then [set up the client](#the-client-the-same-for-all-four).

## Ubuntu, as root

This uses the Debian package from [`packaging/linux`](../packaging/linux).
[docs/setup.md](setup.md#a-debian-or-ubuntu-server-and-a-linux-laptop)
shows how to build it. It installs `noiseshd` to `/usr/bin` and a
systemd unit, which starts disabled, and it keeps its files in
`/etc/noisesh`.

```sh
sudo apt install ./noiseshell_amd64.deb

# Optional, before the first start: the port and the host key's KEM.
sudoedit /etc/default/noiseshd       # NOISESHD_PORT=41234, NOISESHD_KEM=...

sudo systemctl enable --now noiseshd
```

The unit the package installs as `/usr/lib/systemd/system/noiseshd.service`
is, without its comments:

```ini
[Unit]
Description=noiseshell server (noiseshd)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/default/noiseshd
ExecStartPre=/usr/lib/noiseshell/noiseshd-firstrun
ExecStart=/usr/bin/noiseshd --config /etc/noisesh/noiseshd.toml $NOISESHD_FLAGS
Restart=on-failure
RestartSec=5
KillMode=process

[Install]
WantedBy=multi-user.target
```

`noiseshd-firstrun` does what the FreeBSD rc.d script does on the
first start. It creates whatever is missing of `/etc/noisesh/host_key`,
`/etc/noisesh/pq.toml` and `/etc/noisesh/noiseshd.toml`, with one tcp
listener on `NOISESHD_PORT` or a random port in 20000–60000.

```sh
sudo grep '^listen' /etc/noisesh/noiseshd.toml     # the port to open
sudo ufw allow 41234/tcp                        # if you use ufw
journalctl -u noiseshd
```

On Linux each role is confined with Landlock and `no_new_privs`, and
a QUIC listener needs no acknowledgement. The kernels of Ubuntu 22.04
and later have Landlock. On a kernel without it, noiseshd refuses to
start unless `/etc/noisesh/noiseshd.toml` has, above its first
`[[listener]]`:

```toml
sandbox_allow_partial = ["key-no-landlock", "transport-no-landlock"]
```

Authorized keys work as on FreeBSD: each user's
`~/.noisesh/authorized.toml`, or root's
`/etc/noisesh/authorized.d/<user>.toml`, which wins when it exists.

To pin the host key:

```sh
sudo noiseshd host-line | grep 203.0.113.7 > myserver.hostline
```

Then [set up the client](#the-client-the-same-for-all-four).

## Ubuntu, as your own user

You need the binaries but not root. If an administrator installed the
package, use `/usr/bin/noiseshd`, and leave the system `noiseshd`
service disabled. Otherwise, build them as in the
[quick start](../README.md#build) and copy `bin/*` to `~/.local/bin`.
Then use `%h/.local/bin/noiseshd` in the unit below.

The files are the same as on FreeBSD, with `shuf` to pick the port:

```sh
mkdir -p ~/.noisesh/server
noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256 \
  --out ~/.noisesh/server/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem X448-CTIDH1024-sntrup761-HQC256 \
  --name pq --out ~/.noisesh/server/pq.toml

port=$(shuf -i 20000-60000 -n 1)
cat > ~/.noisesh/server/noiseshd.toml <<EOT
host_key = "$HOME/.noisesh/server/host_key"
[[listener]]
transport = "tcp"
listen    = "tcp:0.0.0.0:$port"
protocol  = "pq.toml"
EOT
grep '^listen' ~/.noisesh/server/noiseshd.toml
```

Linux keeps ports below 1024 for root
(`net.ipv4.ip_unprivileged_port_start`). Landlock needs no privilege,
so the roles are confined as in root mode, and the same
`sandbox_allow_partial` applies on a kernel without it.

Run it as a systemd user service. Write
`~/.config/systemd/user/noiseshd.service`:

```sh
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/noiseshd.service <<'EOT'
[Unit]
Description=noiseshell server for %u (noiseshd)

[Service]
ExecStart=/usr/bin/noiseshd --config %h/.noisesh/server/noiseshd.toml
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOT
```

Then enable it, and let it run while you are logged out:

```sh
systemctl --user daemon-reload
systemctl --user enable --now noiseshd
loginctl enable-linger "$USER"
journalctl --user -u noiseshd
```

Without lingering, systemd starts the service when you log in and
stops it when your last session ends. With it, the service starts at
boot. If `loginctl enable-linger` is refused, an administrator runs
`sudo loginctl enable-linger <you>` once. Run `systemctl --user` from a
real login, over ssh or at the console, not under `su` or `sudo`.

Authorize your keys in `~/.noisesh/authorized.toml`, which is the only
file this server reads. To pin the host key:

```sh
noiseshd host-line --config ~/.noisesh/server/noiseshd.toml | grep 203.0.113.7 > myserver.hostline
```

## The client, the same for all four

On the laptop, with noisesh installed and a key made with
`noisesh-keygen key new --kind kem --scheme X448-CTIDH1024-sntrup761-HQC256`:

```sh
# Pin the host key and write the server's protocol as ~/.noisesh/myserver.toml.
scp myserver:/tmp/myserver.hostline .           # or wherever you saved it
noisesh-keygen host add - --name myserver < myserver.hostline

# Send your public key to the server, then authorize it there
# (~/.noisesh/authorized.toml, as above).
ssh myserver mkdir -p .noisesh/keys
scp ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256.pub myserver:.noisesh/keys/laptop.pub
```

Add the server to `~/.noisesh/config.toml` with the port from its
`listen` line:

```toml
[[host]]
name      = "myserver"
address   = "203.0.113.7:41234"
transport = "tcp"
protocol  = "myserver"
```

Then `noisesh myserver`. The client logs in as your local user name
unless the `[[host]]` entry sets `user = "..."` or you run
`noisesh alice@myserver`. A server run as your own user accepts only
the account it runs as, and logs anything else as refused:

```
msg=refused user=root ... err="... user \"root\" is not \"alice\", the only account this server serves"
```

If you skip pinning, the first connection shows the host key's picture
and words and asks. Compare them with `noiseshd fingerprint` on the
server (`noiseshd fingerprint --config ~/.noisesh/server/noiseshd.toml`
in user mode). The client still needs the protocol file, as described
in [docs/setup.md](setup.md#copy-and-paste-the-config-sections).
