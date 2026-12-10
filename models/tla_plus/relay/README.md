# relay: the privsep stream relay's teardown

## RelayFail.tla — `privsep/relay/conn.go`, `stream.go`, `bridge.go`

**Modelled.** `framedConn.fail` (close `c.closed`; under `c.mu` fail every
registered stream, waking its readers; close the socketpair file) against
stream registration under `c.mu` (`openWithID` for each real stream the
transport accepts, `registerStream` for a session-side open, the read
loop's `flagOpen`), followed by bridgeFramed writing the open (or open
reply) and splicing the stream, whose relay->network copy blocks in
`stream.Read`.

**Abstracted.** One stream per registrar; a socketpair write succeeds iff
the file is still open; once the file is closed the read loop is gone and
no peer frame can end a read.

**Checked.** `FailedReachesAll`: once `fail` has finished, every stream a
reader is blocked on has been failed (or finished by the peer).
`Termination` (every splice ends, so `bridgeFramed`'s `wg.Wait` returns).

| configuration | code | result |
|---|---|---|
| RelayFail | PR #25 (`Fixed = TRUE`) | ok |
| (removed) RelayFail, `Fixed = FALSE` | before PR #25 | **violation FailedReachesAll** |

**Finding (real, narrow race; a leak in a long-lived process; fixed by PR #25, reproduces with `Fixed = FALSE`).** Trace:
`fail` closes `c.closed` and runs its loop over the streams registered so
far; the transport's accept loop, not yet stopped (it is stopped by
`real.Close()` from another goroutine, bridge.go:49-55), gets a real
stream and `openWithID` registers it after the loop; the open frame's
write succeeds because `fail` has not yet closed the file (conn.go:160);
the file closes and the read loop ends; `spliceStream`'s
`io.Copy(real, fs)` now blocks in `fs.Read` for ever, since nothing will
fail, fin or reset that stream. `bridgeFramed`'s `wg.Wait()` (bridge.go:107)
never returns, so the transport role (one process for all connections)
keeps that handler's goroutines and buffers for its lifetime. The read
loop's `flagOpen` path has the same window: a stream registered after the
loop can still be handed to `AcceptStream`, whose select may pick it over
`c.closed`.

**Fix** (PR #25; `Fixed = TRUE`): `fail` sets `c.dead` under `c.mu` in the
same critical section as its loop, and every registration refuses a dead
connection.

**Related, by inspection (not modelled).** `OpenStream` cancelled by its
context deletes its token, but a reply already taken by the read loop
registers the stream and hands it to a waiter that has gone: that stream
and its real counterpart stay open until the connection ends. PR #25 also fixes this,
and a reply dropped because the open was already cancelled, which left
the transport's stream open with nobody told.
