# Setting up a server and a laptop

The [README's quick start](../README.md#quick-start) runs a server and a
client on one machine. This page connects a laptop to a server you
already reach with ssh. The first section does it with commands on a
Debian or Ubuntu server; the others are different routes to the same
place. Each of them assumes the server package is installed and started
(steps 1–3 of the first section).

Every server here runs as root and serves every account. To run one as
your own user instead, serving only your account,
see [run-modes.md](run-modes.md).

## A Debian or Ubuntu server and a Linux laptop

You need a Debian or Ubuntu server you can `ssh myserver` into and use
sudo on, and a Linux laptop. Below, `203.0.113.7` stands for your
server's address.

No release is published yet, so build the package first, on a Linux
amd64 machine with Go 1.27, a C compiler and
[nfpm](https://nfpm.goreleaser.com) (the Packages workflow in CI does the
same):

```sh
git clone https://github.com/katzenpost/noiseshell_go
cd noiseshell_go
go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest
make linux-packages NFPM="$(go env GOPATH)/bin/nfpm"
scp dist/noiseshell_*_amd64.deb myserver:noiseshell_amd64.deb
cp dist/noiseshell_*_amd64.deb ~/noiseshell_amd64.deb
```

**On the server** (in an ssh session):

```sh
# 1. Install the package.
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
# 4. Install the same package.
sudo apt install ~/noiseshell_amd64.deb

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
connection, use the [agent](agent.md). Port forwarding works as with
ssh: `noisesh -N -L 8080:localhost:80 myserver`.
## Copy and paste the config sections

Only the key file goes over scp. You copy everything else from one
terminal into the other.

1. On the server, show the protocol file and the host key's fingerprint:

   ```sh
   cat /etc/noisesh/pq.toml
   sudo noiseshd fingerprint
   sudo grep listen /etc/noisesh/noiseshd.toml
   ```

2. On the laptop, paste the protocol file into
   `~/.noisesh/myserver.toml`, and set `name = "myserver"` in
   it. Then add the host to `~/.noisesh/config.toml`, using the
   server's address and the port from the `listen` line:

   ```toml
   [[host]]
   name      = "myserver"
   address   = "203.0.113.7:41234"
   transport = "tcp"
   protocol  = "myserver"
   ```

3. Copy the laptop's public key to the server and authorize it there
   (as in step 7 above):

   ```sh
   ssh myserver mkdir -p .noisesh/keys
   scp ~/.noisesh/keys/id_x448-ctidh1024-sntrup761-hqc256.pub myserver:.noisesh/keys/laptop.pub
   ```

   and in `~/.noisesh/authorized.toml` on the server:

   ```toml
   [[key]]
   file = "keys/laptop.pub"
   ```

4. `noisesh myserver`. The first connection shows the host key's
   picture and six words. Compare them with what `noiseshd fingerprint`
   printed in step 1, then answer `yes`. The key is pinned from then on.

   ![noiseshd fingerprint on the server](img/fingerprint-server.png)

   ![the first-connection prompt on the laptop](img/fingerprint-prompt.png)

## Trust on first use

If you skip pinning the host key (step 6 above),
the first `noisesh myserver` shows the fingerprint and asks. Compare it
with `sudo noiseshd fingerprint` on the server over a channel you trust.
The client still needs the protocol file, as in the section above.

## Other servers

- **FreeBSD and HardenedBSD:** the
  [FreeBSD package](../packaging/freebsd/README.md) works the same way
  under `/usr/local/etc/noisesh`, started with
  `sysrc noiseshd_enable=YES` and `service noiseshd start`.
- **Arch Linux:** install the `dist/noiseshell-*.pkg.tar.zst` that
  `make linux-packages` builds with `sudo pacman -U`. The rest is the same as
  for Debian.
- **NixOS:** import the flake's `nixosModules.default` and set
  `services.noiseshd.enable = true;` (and `port` and `openFirewall` if
  you want).

