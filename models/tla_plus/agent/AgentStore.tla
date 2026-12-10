----------------------------- MODULE AgentStore -----------------------------
(***************************************************************************)
(* The concurrency of agent.Store (agent/store.go) as the agent daemon     *)
(* drives it (agent/server.go): Store.mu, the per-identity operation lock  *)
(* identity.ops (a sync.RWMutex), the confirm re-check, Add replacing a    *)
(* key, Remove, lifetime reaping (both the timer's Reap and the reap that  *)
(* runs inside every admit), Lock, and Serve's closing RemoveAll.          *)
(*                                                                         *)
(* Abstractions.  Key material is a boolean "wiped" per identity object.   *)
(* An identity object is <<fingerprint, generation>>: Add for a           *)
(* fingerprint already stored creates the next generation.  The confirm    *)
(* prompt is a nondeterministic yes/no (its own concurrency is            *)
(* AgentConfirm.tla).  Time is abstracted to an environment action that    *)
(* may expire any created identity at any moment.  A critical section      *)
(* that cannot block inside (Lock ... Unlock with no wait in between) is   *)
(* one atomic step guarded by mu = None; admit, which takes an RWMutex     *)
(* read lock while holding mu (store.go:315), is split so that the wait    *)
(* is visible.  sync.RWMutex is modelled with Go's writer preference: a    *)
(* writer that has announced itself (wq) blocks new readers.               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    FPs,     \* fingerprints (model values)
    Ops,     \* client operations, each one DH/Decapsulate call (model values)
    MaxGen,  \* how many times Add may replace a fingerprint's identity
    Actors,  \* which of the store's mutators run, a subset of AllMutators
    None     \* model value

AllMutators == {"add", "remove", "reap", "close", "lock"}
Mutators    == Actors

ASSUME Actors \subseteq AllMutators
Procs    == Ops \cup Mutators
Objs     == FPs \X (0..MaxGen)

VARIABLES
    mu,       \* Store.mu holder, or None
    map,      \* Store.ids: FPs -> Objs \cup {None}
    expired,  \* identities whose lifetime has run out (time abstraction)
    locked,   \* Store.locked
    conf,     \* cons.Confirm of each identity (fixed at creation)
    created,  \* identities that exist (were in the map at some point)
    readers,  \* identity.ops read-lock holders
    wq,       \* identity.ops writer that has announced itself (Lock pending)
    wr,       \* identity.ops writer holding the lock
    wiped,    \* identity.wipe has zeroed the key
    pc,       \* program counter per process
    target,   \* the fingerprint an operation asks for
    held,     \* the identity an operation resolved (use's id)
    towipe,   \* the identities a process must wipe after releasing mu
    cur,      \* the identity being wiped right now
    ret,      \* where a process goes after its wipe loop
    nextGen,  \* next generation Add creates per fingerprint
    closed,   \* Serve's deferred store.Close has finished
    outcome   \* per operation: "none", "used", "err", "refused"

vars == <<mu, map, expired, locked, conf, created, readers, wq, wr, wiped,
          pc, target, held, towipe, cur, ret, nextGen, closed, outcome>>

Mapped(m) == {m[f] : f \in FPs} \ {None}
Reaped(m) == [f \in FPs |-> IF m[f] \in expired THEN None ELSE m[f]]

TypeOK ==
    /\ mu \in Procs \cup {None}
    /\ map \in [FPs -> Objs \cup {None}]
    /\ expired \subseteq Objs
    /\ locked \in BOOLEAN
    /\ conf \in [Objs -> BOOLEAN]
    /\ readers \in [Objs -> SUBSET Ops]
    /\ wq \in [Objs -> Procs \cup {None}]
    /\ wr \in [Objs -> Procs \cup {None}]
    /\ wiped \in [Objs -> BOOLEAN]
    /\ towipe \in [Procs -> SUBSET Objs]

Init ==
    /\ mu = None
    /\ map = [f \in FPs |-> <<f, 0>>]
    /\ expired = {}
    /\ locked = FALSE
    /\ conf \in [Objs -> BOOLEAN]
    /\ created = {<<f, 0>> : f \in FPs}
    /\ readers = [o \in Objs |-> {}]
    /\ wq = [o \in Objs |-> None]
    /\ wr = [o \in Objs |-> None]
    /\ wiped = [o \in Objs |-> FALSE]
    /\ pc = [p \in Procs |-> "start"]
    /\ target = [p \in Ops |-> None]
    /\ held = [p \in Ops |-> None]
    /\ towipe = [p \in Procs |-> {}]
    /\ cur = [p \in Procs |-> None]
    /\ ret = [p \in Procs |-> "done"]
    /\ nextGen = [f \in FPs |-> 1]
    /\ closed = FALSE
    /\ outcome = [p \in Ops |-> "none"]

-----------------------------------------------------------------------------
(* identity.wipe (store.go:365) over towipe[p], one identity at a time.    *)
(* W1: ops.Lock announces the writer; W2: it waits for the readers; W3:    *)
(* zero, ops.Unlock.                                                       *)

W1(p) ==
    /\ pc[p] = "w1"
    /\ IF towipe[p] = {}
         THEN /\ pc' = [pc EXCEPT ![p] = ret[p]]
              /\ UNCHANGED <<wq, cur>>
         ELSE \E o \in towipe[p] :
                /\ wq[o] = None /\ wr[o] = None
                /\ wq' = [wq EXCEPT ![o] = p]
                /\ cur' = [cur EXCEPT ![p] = o]
                /\ pc' = [pc EXCEPT ![p] = "w2"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wr,
                   wiped, target, held, towipe, ret, nextGen, closed, outcome>>

W2(p) ==
    /\ pc[p] = "w2"
    /\ readers[cur[p]] = {}
    /\ wr' = [wr EXCEPT ![cur[p]] = p]
    /\ wq' = [wq EXCEPT ![cur[p]] = None]
    /\ pc' = [pc EXCEPT ![p] = "w3"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wiped,
                   target, held, towipe, cur, ret, nextGen, closed, outcome>>

W3(p) ==
    /\ pc[p] = "w3"
    /\ wiped' = [wiped EXCEPT ![cur[p]] = TRUE]
    /\ wr' = [wr EXCEPT ![cur[p]] = None]
    /\ towipe' = [towipe EXCEPT ![p] = @ \ {cur[p]}]
    /\ cur' = [cur EXCEPT ![p] = None]
    /\ pc' = [pc EXCEPT ![p] = "w1"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wq,
                   target, held, ret, nextGen, closed, outcome>>

Wipe(p) == W1(p) \/ W2(p) \/ W3(p)

-----------------------------------------------------------------------------
(* One DH or Decapsulate: Store.use (store.go:286) and admit (:310).       *)

OpStart(p) ==
    /\ pc[p] = "start"
    /\ \E f \in FPs : target' = [target EXCEPT ![p] = f]
    /\ pc' = [pc EXCEPT ![p] = "a1"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wq, wr,
                   wiped, held, towipe, cur, ret, nextGen, closed, outcome>>

\* s.mu.Lock() in admit (store.go:311); first or second (confirmed) admit.
Acquire(p) ==
    /\ pc[p] \in {"a1", "a2"}
    /\ mu = None
    /\ mu' = p
    /\ pc' = [pc EXCEPT ![p] = IF @ = "a1" THEN "c1" ELSE "c2"]
    /\ UNCHANGED <<map, expired, locked, conf, created, readers, wq, wr,
                   wiped, target, held, towipe, cur, ret, nextGen, closed,
                   outcome>>

\* reapLocked and checkLocked under mu (store.go:312-314).  The first
\* admit of a confirm key releases mu without the read lock; the second
\* admit insists on the same identity object (want).
Check(p) ==
    /\ pc[p] \in {"c1", "c2"}
    /\ LET m2 == Reaped(map)
           id == m2[target[p]]
           ok == ~locked /\ id # None /\ (pc[p] = "c2" => id = held[p])
       IN /\ map' = m2
          /\ towipe' = [towipe EXCEPT ![p] = Mapped(map) \cap expired]
          /\ IF ~ok
               THEN /\ mu' = None
                    /\ outcome' = [outcome EXCEPT ![p] = "err"]
                    /\ ret' = [ret EXCEPT ![p] = "done"]
                    /\ pc' = [pc EXCEPT ![p] = "w1"]
                    /\ UNCHANGED held
               ELSE IF pc[p] = "c1" /\ conf[id]
                 THEN /\ mu' = None
                      /\ held' = [held EXCEPT ![p] = id]
                      /\ ret' = [ret EXCEPT ![p] = "ask"]
                      /\ pc' = [pc EXCEPT ![p] = "w1"]
                      /\ UNCHANGED outcome
                 ELSE /\ held' = [held EXCEPT ![p] = id]
                      /\ pc' = [pc EXCEPT ![p] = "rl"]
                      /\ UNCHANGED <<mu, ret, outcome>>
    /\ UNCHANGED <<expired, locked, conf, created, readers, wq, wr, wiped,
                   target, cur, nextGen, closed>>

\* id.ops.RLock() while still holding s.mu (store.go:315), then Unlock;
\* wipeAll(expired) then runs while this operation holds its read lock.
RLockUnderMu(p) ==
    /\ pc[p] = "rl"
    /\ wq[held[p]] = None /\ wr[held[p]] = None
    /\ readers' = [readers EXCEPT ![held[p]] = @ \cup {p}]
    /\ mu' = None
    /\ ret' = [ret EXCEPT ![p] = "backend"]
    /\ pc' = [pc EXCEPT ![p] = "w1"]
    /\ UNCHANGED <<map, expired, locked, conf, created, wq, wr, wiped, target,
                   held, towipe, cur, nextGen, closed, outcome>>

\* s.ask (store.go:428): yes, or no / error / timeout.
Ask(p) ==
    /\ pc[p] = "ask"
    /\ \/ pc' = [pc EXCEPT ![p] = "a2"] /\ UNCHANGED outcome
       \/ /\ pc' = [pc EXCEPT ![p] = "done"]
          /\ outcome' = [outcome EXCEPT ![p] = "refused"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wq, wr,
                   wiped, target, held, towipe, cur, ret, nextGen, closed>>

\* The backend call, then defer id.ops.RUnlock() (store.go:257-262).
Backend(p) ==
    /\ pc[p] = "backend"
    /\ readers' = [readers EXCEPT ![held[p]] = @ \ {p}]
    /\ outcome' = [outcome EXCEPT ![p] = "used"]
    /\ pc' = [pc EXCEPT ![p] = "done"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, wq, wr, wiped,
                   target, held, towipe, cur, ret, nextGen, closed>>

OpStep(p) ==
    OpStart(p) \/ Acquire(p) \/ Check(p) \/ RLockUnderMu(p) \/ Ask(p)
    \/ Backend(p) \/ Wipe(p)

-----------------------------------------------------------------------------
(* The store's mutators, each run once by some connection or the server.   *)
(* Each is mu.Lock ... mu.Unlock with no wait inside, then wipes.           *)

\* Add (store.go:131-137): replace map[f], wipe the old identity.
Add ==
    /\ pc["add"] = "start" /\ mu = None
    /\ \/ \E f \in FPs :
            /\ nextGen[f] <= MaxGen
            /\ LET new == <<f, nextGen[f]>> IN
                 /\ map' = [map EXCEPT ![f] = new]
                 /\ created' = created \cup {new}
                 /\ nextGen' = [nextGen EXCEPT ![f] = @ + 1]
                 /\ towipe' = [towipe EXCEPT !["add"] =
                                  IF map[f] = None THEN {} ELSE {map[f]}]
                 /\ pc' = [pc EXCEPT !["add"] = "w1"]
       \/ /\ \A f \in FPs : nextGen[f] > MaxGen
          /\ pc' = [pc EXCEPT !["add"] = "done"]
          /\ UNCHANGED <<map, created, nextGen, towipe>>
    /\ UNCHANGED <<mu, expired, locked, conf, readers, wq, wr, wiped, target,
                   held, cur, ret, closed, outcome>>

\* Remove (store.go:160).
Remove ==
    /\ pc["remove"] = "start" /\ mu = None
    /\ \E f \in FPs :
         /\ map' = [map EXCEPT ![f] = None]
         /\ towipe' = [towipe EXCEPT !["remove"] =
                          IF map[f] = None THEN {} ELSE {map[f]}]
    /\ pc' = [pc EXCEPT !["remove"] = "w1"]
    /\ UNCHANGED <<mu, expired, locked, conf, created, readers, wq, wr, wiped,
                   target, held, cur, ret, nextGen, closed, outcome>>

\* Reap on the server's timer (store.go:352).
Reap ==
    /\ pc["reap"] = "start" /\ mu = None
    /\ map' = Reaped(map)
    /\ towipe' = [towipe EXCEPT !["reap"] = Mapped(map) \cap expired]
    /\ pc' = [pc EXCEPT !["reap"] = "w1"]
    /\ UNCHANGED <<mu, expired, locked, conf, created, readers, wq, wr, wiped,
                   target, held, cur, ret, nextGen, closed, outcome>>

\* Serve's deferred s.store.Close() = RemoveAll (server.go:52, store.go:174).
\* Serve does not wait for its connection goroutines, so they run on.
Close ==
    /\ pc["close"] = "start" /\ mu = None
    /\ map' = [f \in FPs |-> None]
    /\ towipe' = [towipe EXCEPT !["close"] = Mapped(map)]
    /\ ret' = [ret EXCEPT !["close"] = "closed"]
    /\ pc' = [pc EXCEPT !["close"] = "w1"]
    /\ UNCHANGED <<mu, expired, locked, conf, created, readers, wq, wr, wiped,
                   target, held, cur, nextGen, closed, outcome>>

Closed ==
    /\ pc["close"] = "closed"
    /\ closed' = TRUE
    /\ pc' = [pc EXCEPT !["close"] = "done"]
    /\ UNCHANGED <<mu, map, expired, locked, conf, created, readers, wq, wr,
                   wiped, target, held, towipe, cur, ret, nextGen, outcome>>

\* Lock (store.go:187); Unlock adds nothing to the interleavings here.
LockStore ==
    /\ pc["lock"] = "start" /\ mu = None
    /\ locked' = TRUE
    /\ pc' = [pc EXCEPT !["lock"] = "done"]
    /\ UNCHANGED <<mu, map, expired, conf, created, readers, wq, wr, wiped,
                   target, held, towipe, cur, ret, nextGen, closed, outcome>>

MutStep(p) ==
    \/ p = "add" /\ Add
    \/ p = "remove" /\ Remove
    \/ p = "reap" /\ Reap
    \/ p = "close" /\ (Close \/ Closed)
    \/ p = "lock" /\ LockStore
    \/ Wipe(p)

\* Time: any identity's lifetime may run out at any moment.
Expire ==
    \E o \in created \ expired :
        /\ expired' = expired \cup {o}
        /\ UNCHANGED <<mu, map, locked, conf, created, readers, wq, wr, wiped,
                       pc, target, held, towipe, cur, ret, nextGen, closed,
                       outcome>>

AllDone == \A p \in Procs : pc[p] = "done"

\* A finished run stutters rather than counting as a deadlock.
Finished == AllDone /\ UNCHANGED vars

Next ==
    \/ \E p \in Ops : OpStep(p)
    \/ \E p \in Mutators : MutStep(p)
    \/ Expire
    \/ Finished

Spec ==
    /\ Init /\ [][Next]_vars
    /\ \A p \in Ops : WF_vars(OpStep(p))
    /\ \A p \in Mutators : WF_vars(MutStep(p))

-----------------------------------------------------------------------------
(* Safety.                                                                 *)

\* No operation uses a key that has been zeroed (the identity removed,
\* replaced or expired while the operation was in flight).
NoUseAfterWipe ==
    \A o \in Objs : readers[o] # {} => ~wiped[o]

\* The RWMutex: a writer excludes readers.  With NoUseAfterWipe this is the
\* ownership discipline for identity.backend and identity.raw: they are
\* touched by readers only under RLock, and zeroed only under Lock.
RWExclusive ==
    \A o \in Objs : wr[o] # None => readers[o] = {}

\* A wipe only ever starts on an identity already out of the map, so no
\* new operation can be admitted on it.
WipeOnlyUnmapped ==
    \A o \in Objs : (wq[o] # None \/ wr[o] # None \/ wiped[o])
                        => o \notin Mapped(map)

\* admit takes the read lock while holding Store.mu.  That never waits:
\* had a writer announced itself on that identity, every other store
\* call would block on mu behind it.
NoWaitUnderMu ==
    \A p \in Ops : pc[p] = "rl" => wq[held[p]] = None /\ wr[held[p]] = None

\* Store.ids and Store.locked change only under Store.mu: either an atomic
\* Lock..Unlock step (mu free before and after) or the admit holding it.
MapGuarded ==
    [][(map' # map \/ locked' # locked) =>
          (mu = None /\ mu' = None) \/ (mu \in Ops /\ pc[mu] \in {"c1","c2"})]_vars

(* Liveness.                                                               *)

\* Every operation and every mutator finishes: no deadlock between mu and
\* the identity locks, and every waiter on an identity lock is released.
Termination == <>AllDone

(* Expected to FAIL (see README): after Serve's Close, no key is left.      *)
KeysWipedAtExit ==
    (closed /\ AllDone) => \A o \in created : wiped[o]
=============================================================================
