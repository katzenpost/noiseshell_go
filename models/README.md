# Concurrency models

Formal models of noiseshell's *application* concurrency: goroutines,
channels, mutexes, timers, cancellation and shutdown order. They do not
model the cryptography or the wire protocol; a record is an opaque value
and a key is a bit that says whether it has been zeroed.

Each subsystem has a directory under `tla/` with:

- one or more TLA+ specifications (`*.tla`), written as plain transition
  systems (a `pc` per goroutine, one action per step that matters, each
  annotated with the Go source line it stands for) rather than PlusCal, so
  they need no translation step and carry over directly to a transition
  system prover such as Lean with Veil later;
- TLC configurations (`*.cfg`), each small enough to check in seconds to
  minutes;
- a README saying what is abstracted, what is checked, and what TLC
  found.

## What is checked

Safety properties are invariants (`INVARIANTS`) or action properties;
ownership ("this field is touched only under that lock" or "only by its
owning goroutine") is written as an invariant over who holds what.
Liveness ("every waiter is released", "every frame is eventually sent") is
checked under weak fairness of the goroutines, with the environment
(clients, timers, the user) unfair unless a configuration says otherwise.
TLC also reports any deadlock; a finished run stutters explicitly so it
is not mistaken for one.

## Expected violations

The first line of every configuration states the expected result:

    \* expect: ok
    \* expect: violation NAME
    \* expect: deadlock

`violation` configurations record a counterexample found in the code as
it is: they keep failing the way they should until the code is fixed,
when the configuration flips to `ok` (or a `Fixed` constant selects the
repaired behaviour). The subsystem READMEs give each counterexample as a
trace mapped to source lines.

## Running TLC

CI (`.github/workflows/models.yml`) runs every configuration on each pull
request that touches `models/`, with tla2tools.jar at a pinned release and
checksum, and fails on any unexpected result. Locally (FreeBSD):

    pkg install openjdk21
    fetch https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    models/run-tlc.sh ./tla2tools.jar            # every model
    models/run-tlc.sh ./tla2tools.jar Coalescer  # configurations matching a filter
