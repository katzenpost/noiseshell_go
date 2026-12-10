# Sandbox

The key and transport roles confine themselves after setup (Capsicum on
FreeBSD, Landlock with no_new_privs on Linux, pledge on OpenBSD), check
the result (FreeBSD `cap_getmode`; Linux no_new_privs, the Landlock ABI
and a refused probe open) and report it to the broker, which logs
`sandbox status role=... mechanism=... mode=full|partial|none` at Info.
`noiseshd.toml` sets the policy:

```toml
sandbox = "required"                        # the default; or "best-effort"
sandbox_allow_partial = ["transport-quic"]  # acknowledged partial modes
```

Under `required` the server exits with an error if a role reports `none`
(macOS, which has no mechanism) or a `partial` mode not listed in
`sandbox_allow_partial`; `NOISESH_NO_SANDBOX=1` and `--no-privsep` are
startup errors. The one partial mode on FreeBSD is a QUIC listener
(`transport-quic`): capability mode forbids the `sendto` a UDP server
needs, so that transport gets per-descriptor rights only; run the daemon
in a jail. On Linux a kernel without Landlock is `key-no-landlock` and
`transport-no-landlock`. `best-effort` logs every report and runs
regardless. To check from outside on FreeBSD, `procstat -s <pid>` prints
`C` in FLAGS for a process in capability mode (the role pids are in the
`spawned` log lines). Details: spec section 11.5.

