# noisesh-agent

To keep the identity key out of `noisesh` entirely, run the agent and add
the key to it; `noisesh` uses the agent automatically when its socket
exists (`-o IdentityAgent=none` opts out):

```sh
eval "$(noisesh-agent)"                      # starts it in the background; sets NOISESH_AUTH_SOCK, NOISESH_AGENT_PID
noisesh-agent add ~/.local/share/noisesh/keys/id_x25519 \
  --host 127.0.0.1:7447 --lifetime 1h
noisesh-agent list
noisesh local uname -a                       # the handshake's DH runs in the agent
eval "$(noisesh-agent -k)"                   # stops it and unsets both
```

`noisesh-agent lock` works as ssh-agent's does: it hides the keys and
refuses every operation until `unlock`, but the decrypted keys stay in the
agent's memory; `remove`, `remove-all`, a key's lifetime or stopping the
agent are what clear them. The lock passphrase is kept only as an Argon2id
hash, and failed unlocks are answered after a growing delay. `--confirm`
prompts on the agent's terminal, which a daemonised agent does not have:
run `noisesh-agent -D` in a terminal for confirm keys. The agent serves only
its own uid (checked on every connection) and at most 32 connections at once.

