# agent: the identity store and the confirm prompt

## AgentStore.tla — `agent/store.go`, `agent/server.go`

**Modelled.** `Store.mu`; each identity's operation lock `identity.ops`
(a `sync.RWMutex`, with Go's writer preference: an announced writer blocks
new readers); `use`/`admit` including the read lock taken *while holding*
`Store.mu` (store.go:315) and the reap inside every admit, whose wipes run
while the operation holds its own read lock; the confirm re-check (the
second admit insists on the same identity object); `Add` replacing a
fingerprint's identity; `Remove`; the timer's `Reap`; `Lock`; and
`Serve`'s deferred `Store.Close` (`RemoveAll`), which does not wait for
connection goroutines.

**Abstracted.** A key is a `wiped` bit; an identity object is
`<<fingerprint, generation>>`; the confirm answer is a nondeterministic
yes/no; time is an environment action that may expire any identity at any
moment; a critical section with no wait inside is one atomic step.

**Checked.** `NoUseAfterWipe` (no operation holds a key that was zeroed),
`RWExclusive` (the ownership discipline for `backend`/`raw`: read under
`RLock`, zeroed under `Lock`), `WipeOnlyUnmapped` (a wipe starts only on an
identity already out of the map), `NoWaitUnderMu` (the `RLock` taken under
`Store.mu` never waits, so a pending wipe cannot stall the whole store),
`MapGuarded` (`ids` and `locked` change only under `Store.mu`), and
`Termination` (every operation and mutator finishes, so every waiter on an
identity lock is released) under weak fairness.

| configuration | actors | result |
|---|---|---|
| AgentStoreRemove | 2 ops, add, remove, lock; 1 fingerprint | ok (503k states) |
| AgentStoreReap | 2 ops, timer reap, reap inside admit; 2 fingerprints | ok (123k states) |
| AgentStoreClose | 1 op, add, remove, close; 1 fingerprint | ok (87k states) |
| AgentStoreExit | add racing close | **violation KeysWipedAtExit** (expected) |

**Finding (minor).** `KeysWipedAtExit`: an `Add` from a connection still
being served when `Serve` returns lands after `RemoveAll`, so that key is
never zeroed (trace: Close takes the map empty → Add inserts `<<f1,1>>` →
Close finishes its wipes → `closed`, `<<f1,1>>` unwiped). The process exits
right after `Serve` returns, so the window is tiny and the memory goes
back to the kernel; the fix, should it matter, is a `closed` flag in
`Store` under `mu` that makes `Add` refuse and wipe.

## AgentConfirm.tla — `Store.ask`, `TerminalConfirmer`

**Modelled.** `ask`'s goroutine, buffered answer channel and timer; the
confirmer's mutex; the terminal as "the prompt on screen" plus the tty
input queue; the read deadline. The read deadline is set after the store's
timer with the same duration, so it fires only after the store's.

**Checked.** `ConsentForThisRequest` (a use is granted only by a yes typed
in answer to that use's own prompt), `NoStalePrompt` (a prompt is printed
only for a request still waiting), `AllSettle`.

| configuration | code | result |
|---|---|---|
| AgentConfirm | PR #23 (`Fixed = TRUE`) | ok (3 requests) |
| (removed) AgentConfirm, `Fixed = FALSE` | before PR #23 | **violation ConsentForThisRequest** |
| (removed) AgentConfirmStale, `Fixed = FALSE` | before PR #23 | **violation NoStalePrompt** |

The two counterexamples below are in the code before PR #23 and reproduce
with `Fixed = FALSE`; the configurations that recorded them were flipped
when the fix landed.

**Finding 1 (security, fixed), ConsentForThisRequest.** Trace: r1 and r2 start;
r1's timer fires (store gives up); r1 prints its prompt (confirm.go:42);
r1's read deadline passes (:43); the user, back at the terminal, types
`yes` to the prompt still on screen — the line waits in the tty queue; r2
prints its prompt and its `ReadString` returns the queued `yes`; r2 is
granted (store.go:440). r2 may be another destination.

**Finding 2 (liveness, fixed), NoStalePrompt.** Trace: r1 and r2 start; r2's
timer fires and `ask` returns ErrConfirm; r2's goroutine then takes the
mutex and prints a prompt for a use that can no longer happen. Since each
queued prompt holds the terminal for up to ConfirmTimeout, a request
queued behind another times out before it is ever shown.

**Fix** (PR #23): the confirmer takes the request's context; a request
that ended while waiting is not shown, input is flushed (TCIFLUSH) before
printing, the read ends with the request. `Fixed = TRUE` models it.

## AgentStoreIdeal.tla — should have

One keeper goroutine owns the map; every request (acquire, release, add,
remove, close, expire) is a message handled in one step that never
blocks. An operation holds a *lease* (a count the keeper keeps) for its
backend call, and the keeper zeroes a key at the moment it is both out of
the map and unleased. No RWMutex, no lock held across a wait, `Remove`
returns at once, and after close `Add` is refused, so `KeysWipedAtExit`
holds by construction. Checked: `NoUseAfterWipe`, `WipeIsPrompt` (a key is
zeroed exactly when nothing can reach it), `KeysWipedAtExit`, termination:
ok (155k states, 2 operations, 1 fingerprint).

In Rust this is `HashMap<Fp, Arc<Identity>>` owned by one task (or behind
one `Mutex` never held across an await): a lease is an `Arc` clone, the
wipe is `Identity`'s zeroizing `Drop`, and `WipeIsPrompt` is "Drop runs
when the last `Arc` goes". `Identity` is `Send + Sync` (read-only after
creation); only the keeper needs `&mut` to the map.

Gap between have and should have: the Go store gets the same safety from
`Store.mu` plus a per-identity RWMutex, at the cost of `Remove` blocking
until in-flight operations finish and the subtle (but checked) rule that
`admit` takes a read lock while holding `Store.mu`. Not worth a rewrite in
Go; it is the shape to take in Rust.
