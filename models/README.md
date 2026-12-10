# Concurrency models

TLA+ models of noiseshell's *application* concurrency: goroutines,
channels, mutexes, timers, cancellation and shutdown order, checked with
TLC. They do not model the cryptography or the wire protocol: a record is
an opaque value and a key is a bit that says whether it has been zeroed.

```
models/
  run-tlc.sh          run TLC on every configuration (or a filter)
  check-covers.sh     the "models in step with code" check
  tla_plus/<subsystem>/
    *.tla             specifications
    *.cfg             TLC configurations, first line "\* expect: ..."
    covers            the Go code the models abstract, and the commit
                      they were last checked against
    README.md         what is abstracted, what is checked, what TLC found
```

The specifications are plain transition systems (a `pc` per goroutine,
one action per step that matters, each annotated with the Go source line
it stands for) rather than PlusCal, so they need no translation step and
carry over directly to a transition-system prover (Lean with Veil) later.

## What is checked

Safety properties are invariants or action properties. Ownership ("this
field is touched only under that lock", "only by its owning goroutine")
is written as an invariant over who holds what, which is how the models
state the absence of data races. Liveness ("every waiter is released",
"every frame is eventually sent") is checked under weak fairness of the
goroutines, with the environment (clients, timers, the user) unfair unless
a configuration says otherwise. TLC also reports any deadlock; a finished
run stutters explicitly so it is not mistaken for one.

## "Have" and "should have" models

A *have* model abstracts the code as it is, and maps each action to the
source lines it stands for. A *should have* model is the structure we
want: single-owner goroutines with message passing rather than shared
state behind locks, sans-I/O state machines driven by thin adapters,
bounded queues, explicit cancellation and shutdown order. Each should-have
model says how it maps onto Rust ownership (`Send`/`Sync`, `Arc`, `Drop`),
since a Rust implementation is planned. Where a fix is small, the have
model carries a `Fixed` constant selecting the repaired behaviour instead
of a separate model. Should-have models are named `*Ideal.tla`.

## Recorded counterexamples: `expect:`

The first line of every configuration states the result TLC must report:

    \* expect: ok
    \* expect: violation NAME
    \* expect: deadlock

A `violation` configuration records a counterexample found in the code as
it is. It keeps CI green while it fails *that* way, and the subsystem
README gives the trace mapped to source lines. When the code is fixed,
the configuration flips to `ok` (or to `Fixed = TRUE`) in the same pull
request. Any other result, including a parse error, fails CI.

## Running TLC

Locally (FreeBSD; any OS with Java 11 or later works the same):

    pkg install openjdk21
    fetch https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    models/run-tlc.sh ./tla2tools.jar             # every configuration
    models/run-tlc.sh ./tla2tools.jar Coalescer   # those whose path matches

In CI, `.github/workflows/models.yml` runs on every pull request that
touches `models/`: it fetches tla2tools.jar at a pinned release, checks
its SHA-256, and runs one job per configuration so a slow model is
visible on its own. Configurations are kept small (model values, two or
three goroutines of each kind) so each finishes in minutes.

## Keeping the models current

`.github/workflows/models-covers.yml` runs `check-covers.sh` on every pull
request. If the pull request changes a file listed in some model's
`covers`, it must also change that model's directory (at least the
`checked-against:` line, after re-reading the code against the model), or
carry the line

    models: unchanged (<reason>)

in its description or in a commit message, for example
`models: unchanged (log message only)`. Otherwise the job fails and names
the models to review. A `covers` entry is a file path, or a directory
with a trailing `/`.
