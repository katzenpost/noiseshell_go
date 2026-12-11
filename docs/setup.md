# Other ways to set up

The [README](../README.md#quick-start) sets up one Linux server and one
laptop with commands. Here are the other routes to the same place.
Each one assumes the server package is installed and started (steps 1–3
of the quick start).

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
   `~/.noisesh/protocols/myserver.toml`, and set `name = "myserver"` in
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
   (as in the quick start):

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

If you skip pinning the host key (the quick start's `host add` step),
the first `noisesh myserver` shows the fingerprint and asks. Compare it
with `sudo noiseshd fingerprint` on the server over a channel you trust.
The client still needs the protocol file, as in the section above.

## Other servers

- **FreeBSD and HardenedBSD:** the
  [FreeBSD package](../packaging/freebsd/README.md) works the same way
  under `/usr/local/etc/noisesh`, started with
  `sysrc noiseshd_enable=YES` and `service noiseshd start`.
- **Arch Linux:** download `noiseshell-x86_64.pkg.tar.zst` from the same
  release and install it with `sudo pacman -U`. The rest is the same as
  for Debian.
- **NixOS:** import the flake's `nixosModules.default` and set
  `services.noiseshd.enable = true;` (and `port` and `openFirewall` if
  you want).

## One machine, from source

This needs Go 1.27 and a C compiler: hpqc's CTIDH code uses cgo. The
first build takes a few minutes. It runs a server and a client as your
own user on loopback, which is the quickest way to hack on the code:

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

noisesh local uname -a
```

An unprivileged server serves only its own account and reads that
account's `~/.noisesh/authorized.toml`.
