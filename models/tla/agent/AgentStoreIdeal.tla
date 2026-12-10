--------------------------- MODULE AgentStoreIdeal ---------------------------
(***************************************************************************)
(* SHOULD HAVE: the identity store as one owner with leases.               *)
(*                                                                         *)
(* One keeper goroutine owns the map; nobody else touches it.  Every       *)
(* request (acquire, release, add, remove, close, and the reaper's expire) *)
(* is a message in its mailbox, handled in one step that never blocks.     *)
(* An operation acquires a lease on an identity (the keeper counts it),    *)
(* runs its backend call outside the keeper, and releases the lease.  A   *)
(* key is zeroed by the keeper at the moment it is both out of the map and *)
(* unleased; nothing ever waits for a wipe, so there is no RWMutex, no     *)
(* lock held across a wait, and Remove returns at once.  After close the   *)
(* keeper refuses add, so no key outlives the store.                       *)
(*                                                                         *)
(* In Rust this is a HashMap<Fp, Arc<Identity>> owned by one task (or      *)
(* behind one Mutex never held across an await), a lease is an            *)
(* Arc<Identity> clone, and the wipe is Identity's Drop (zeroize): the     *)
(* refcount below is Arc's strong count, and WipeIsPrompt is "Drop runs   *)
(* when the last Arc goes".  Identity is Send + Sync (read-only after      *)
(* creation); only the keeper needs &mut to the map.                       *)
(*                                                                         *)
(* Same abstractions as AgentStore.tla.                                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS FPs, Ops, MaxGen, None

Mutators == {"add", "remove", "expire", "close"}
Procs    == Ops \cup Mutators
Objs     == FPs \X (0..MaxGen)

VARIABLES
    map,      \* owned by the keeper alone
    refs,     \* leases per identity (Arc strong count minus the map's)
    wiped,
    created,
    closed,
    conf,     \* cons.Confirm
    mbox,     \* the keeper's mailbox
    reply,    \* per operation: its reply (a buffered channel of 1)
    pc, target, held

vars == <<map, refs, wiped, created, closed, conf, mbox, reply, pc, target, held>>

Mapped == {map[f] : f \in FPs} \ {None}

Init ==
    /\ map = [f \in FPs |-> <<f, 0>>]
    /\ refs = [o \in Objs |-> 0]
    /\ wiped = [o \in Objs |-> FALSE]
    /\ created = {<<f, 0>> : f \in FPs}
    /\ closed = FALSE
    /\ conf \in [Objs -> BOOLEAN]
    /\ mbox = <<>>
    /\ reply = [p \in Ops |-> None]
    /\ pc = [p \in Procs |-> "start"]
    /\ target = [p \in Ops |-> None]
    /\ held = [p \in Ops |-> None]

Send(m) == mbox' = Append(mbox, m)

\* Drop the map's reference to each of os: zero those with no lease.
Unmap(os) == wiped' = [o \in Objs |-> wiped[o] \/ (o \in os /\ refs[o] = 0)]

-----------------------------------------------------------------------------
(* The keeper: one message, one step, never blocks.                         *)

Keeper ==
    /\ mbox # <<>>
    /\ LET m == Head(mbox) IN
       /\ mbox' = Tail(mbox)
       /\ CASE m.k = "acquire" ->
                 LET id == map[m.fp]
                     ok == ~closed /\ id # None /\ (m.want = None \/ m.want = id)
                     lease == ok /\ (m.want # None \/ ~conf[id])
                 IN /\ reply' = [reply EXCEPT ![m.p] =
                                   IF ~ok THEN [k |-> "err", id |-> None]
                                   ELSE IF lease THEN [k |-> "lease", id |-> id]
                                   ELSE [k |-> "ask", id |-> id]]
                    /\ refs' = IF lease THEN [refs EXCEPT ![id] = @ + 1] ELSE refs
                    /\ UNCHANGED <<map, wiped, created, closed>>
            [] m.k = "release" ->
                 /\ refs' = [refs EXCEPT ![m.id] = @ - 1]
                 /\ wiped' = IF refs[m.id] = 1 /\ m.id \notin Mapped
                               THEN [wiped EXCEPT ![m.id] = TRUE] ELSE wiped
                 /\ UNCHANGED <<map, created, closed, reply>>
            [] m.k = "add" ->
                 IF closed
                   THEN UNCHANGED <<map, refs, wiped, created, closed, reply>>
                   ELSE LET new == <<m.fp, 1>> IN
                        /\ map' = [map EXCEPT ![m.fp] = new]
                        /\ created' = created \cup {new}
                        /\ Unmap({map[m.fp]} \ {None})
                        /\ UNCHANGED <<refs, closed, reply>>
            [] m.k = "remove" ->
                 /\ map' = [map EXCEPT ![m.fp] = None]
                 /\ Unmap({map[m.fp]} \ {None})
                 /\ UNCHANGED <<refs, created, closed, reply>>
            [] m.k = "close" ->
                 /\ map' = [f \in FPs |-> None]
                 /\ closed' = TRUE
                 /\ Unmap(Mapped)
                 /\ UNCHANGED <<refs, created, reply>>
    /\ UNCHANGED <<conf, pc, target, held>>

-----------------------------------------------------------------------------
(* An operation (DH / Decapsulate).                                         *)

OpStart(p) ==
    /\ pc[p] = "start"
    /\ \E f \in FPs : /\ target' = [target EXCEPT ![p] = f]
                      /\ Send([k |-> "acquire", p |-> p, fp |-> f, want |-> None])
    /\ pc' = [pc EXCEPT ![p] = "wait1"]
    /\ UNCHANGED <<map, refs, wiped, created, closed, conf, reply, held>>

Got(p) ==
    /\ pc[p] \in {"wait1", "wait2"} /\ reply[p] # None
    /\ reply' = [reply EXCEPT ![p] = None]
    /\ LET r == reply[p] IN
         IF r.k = "err" THEN pc' = [pc EXCEPT ![p] = "done"] /\ UNCHANGED held
         ELSE IF r.k = "lease"
           THEN /\ held' = [held EXCEPT ![p] = r.id]
                /\ pc' = [pc EXCEPT ![p] = "use"]
           ELSE /\ held' = [held EXCEPT ![p] = r.id]
                /\ pc' = [pc EXCEPT ![p] = "ask"]
    /\ UNCHANGED <<map, refs, wiped, created, closed, conf, mbox, target>>

\* The confirm prompt (AgentConfirm.tla), outside the keeper.
Ask(p) ==
    /\ pc[p] = "ask"
    /\ \/ /\ Send([k |-> "acquire", p |-> p, fp |-> target[p], want |-> held[p]])
          /\ pc' = [pc EXCEPT ![p] = "wait2"]
       \/ pc' = [pc EXCEPT ![p] = "done"] /\ UNCHANGED mbox
    /\ UNCHANGED <<map, refs, wiped, created, closed, conf, reply, target, held>>

\* The backend call under the lease, then release.
Use(p) ==
    /\ pc[p] = "use"
    /\ Send([k |-> "release", id |-> held[p]])
    /\ pc' = [pc EXCEPT ![p] = "done"]
    /\ UNCHANGED <<map, refs, wiped, created, closed, conf, reply, target, held>>

Mutate(p) ==
    /\ pc[p] = "start"
    /\ \/ p = "add"    /\ \E f \in FPs : Send([k |-> "add", fp |-> f])
       \/ p = "remove" /\ \E f \in FPs : Send([k |-> "remove", fp |-> f])
       \/ p = "expire" /\ \E f \in FPs : Send([k |-> "remove", fp |-> f])
       \/ p = "close"  /\ Send([k |-> "close"])
    /\ pc' = [pc EXCEPT ![p] = "done"]
    /\ UNCHANGED <<map, refs, wiped, created, closed, conf, reply, target, held>>

OpStep(p) == OpStart(p) \/ Got(p) \/ Ask(p) \/ Use(p)

AllDone == (\A p \in Procs : pc[p] = "done") /\ mbox = <<>>

Next ==
    \/ Keeper
    \/ \E p \in Ops : OpStep(p)
    \/ \E p \in Mutators : Mutate(p)
    \/ (AllDone /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Keeper)
             /\ \A p \in Ops : WF_vars(OpStep(p))
             /\ \A p \in Mutators : WF_vars(Mutate(p))

-----------------------------------------------------------------------------
NoUseAfterWipe == \A p \in Ops : pc[p] = "use" => ~wiped[held[p]]

\* A key is zeroed exactly when nothing can reach it any more.
WipeIsPrompt ==
    \A o \in created : wiped[o] <=> (o \notin Mapped /\ refs[o] = 0)

\* After close no key is left.
KeysWipedAtExit == (closed /\ AllDone) => \A o \in created : wiped[o]

Termination == <>AllDone
=============================================================================
