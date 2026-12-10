# master: the connection master's hand-over at exit

## MasterIdle.tla — `master/server.go`, `master/client.go`, `cmd/noisesh/main.go`

**Modelled.** The primary noisesh's session, `waitMaster` →
`Server.WaitIdle` (returns once `active` is 0), then the deferred
`ms.Close()` (listener closed, backlog reset) and `c.Close()` (the mux
closed under any session still running); `Serve`'s accept loop, which
increments `active` only *after* `AcceptUnix` returns (server.go:72-93);
`serveOne`'s session; thin clients connecting (`master.Connect`) and
running (`Client.Run`).

**Abstracted.** The listen backlog is a set; descriptor passing, the
request record and the winch stream are one step; a session ends at any
moment while the mux is open and fails once it is closed.

**Checked.** `NoSpuriousFailure`: every thin client either runs its
command to the end on the master or runs it directly; none fails because
the master happened to be exiting. `NoSessionCutOff`.

| configuration | code | result |
|---|---|---|
| MasterIdle | PR #24 (`Fixed = TRUE`) | ok |
| (removed) MasterIdle, `Fixed = FALSE` | before PR #24 | **violation NoSpuriousFailure** |

**Finding (real, narrow race; fixed by PR #24, reproduces with `Fixed = FALSE`).** A thin client that connects while the
primary's session is ending fails with "master: connection lost" instead
of running. Trace: c2 connects (queued in the backlog, not yet accepted,
so `active` is still 0); the primary's session ends; `WaitIdle` sees
`active == 0` and returns; `ms.Close()` closes the listener and the
kernel resets c2's connection; `Client.Run` reports
`master: connection lost` (client.go:83) and noisesh exits with
ExitConnectionError — it never falls back to a direct connection. A
second path: `AcceptUnix` returned but `active++` has not run yet when
`WaitIdle` checks, and the mux is closed under that session.

**Fix** (PR #24; `Fixed = TRUE`): (1) `WaitIdle` becomes `Drain`: under
`Server.mu` it waits for `active == 0` and sets `closing` in the same
critical section; (2) `Serve` checks `closing` under `mu` when counting a
connection and hangs up without reading the request; (3) the master sends
an "accepted" record once a request is counted; (4) a thin client whose
connection ends before that record falls back to dialling directly, as it
does for `ErrNoMaster`. Without (3)/(4) a client cannot tell "the master
never took my request" from "my command ran and the master died", so
falling back could run a command twice.
