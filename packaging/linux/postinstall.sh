#!/bin/sh
# Installed disabled, as sshd is not started for you either.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
fi
cat <<'MSG'
noiseshell: the server is installed but not enabled. To run it:

  systemctl enable --now noiseshd   # first start makes /etc/noisesh/{host_key,pq.toml,noiseshd.toml}
  noiseshd fingerprint              # what clients see on first connect
  grep listen /etc/noisesh/noiseshd.toml   # the port to open in your firewall

Users authorize client keys in ~/.noisesh/authorized.toml:
  [[key]]
  file = "keys/laptop.pub"
MSG
