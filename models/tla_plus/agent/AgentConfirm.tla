---------------------------- MODULE AgentConfirm ----------------------------
(***************************************************************************)
(* The confirm prompt of a --confirm key: Store.ask (agent/store.go:428)   *)
(* and TerminalConfirmer (agent/confirm.go:27, ttyConfirmer :57).          *)
(*                                                                         *)
(* Each request r is one Store.use of a confirm key.  ask starts a         *)
(* goroutine g[r] that calls the confirmer and sends its answer on a      *)
(* buffered channel (capacity 1), and selects between that channel and a  *)
(* timer of ConfirmTimeout.  The confirmer serialises prompts on a mutex   *)
(* (cm), opens /dev/tty, prints the prompt and reads one line with a read  *)
(* deadline of ConfirmTimeout.                                             *)
(*                                                                         *)
(* Abstractions.  Time: the store's timer for r may fire at any moment     *)
(* after ask starts; g[r]'s read deadline is set later than the store's    *)
(* timer with the same duration, so it can fire only once the store's     *)
(* timer has fired.  The terminal: "shown" is the last prompt printed      *)
(* (the text stays on screen after its reader gives up); the user answers  *)
(* the prompt on screen at most once, and the line waits in the tty input  *)
(* queue (inq) until some read takes it.                                   *)
(*                                                                         *)
(* Fixed = TRUE is the code (PR #23); Fixed = FALSE, the code before it,   *)
(* reproduces the recorded counterexamples. The fixed prompter: it skips a *)
(* request whose ask has already returned, discards typeahead (TCIFLUSH)   *)
(* before printing, and its read ends with the request.                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS Reqs, Fixed, None

VARIABLES
    st,       \* Store.ask of r: idle, waiting (in select), granted, denied, timedout
    fired,    \* r's store-side timer has fired
    g,        \* r's confirm goroutine: none, wantmu, reading, exit
    cm,       \* TerminalConfirmer's mutex holder
    shown,    \* the prompt last printed on the terminal
    inq,      \* tty input queue: lines typed, each with the prompt it answered
    ch,       \* r's answer channel (cap 1): None, "yes", "no", "err"
    ansFor,   \* the prompt the line read for r was typed in answer to
    answered  \* prompts the user has answered

vars == <<st, fired, g, cm, shown, inq, ch, ansFor, answered>>

Init ==
    /\ st = [r \in Reqs |-> "idle"]
    /\ fired = [r \in Reqs |-> FALSE]
    /\ g = [r \in Reqs |-> "none"]
    /\ cm = None
    /\ shown = None
    /\ inq = <<>>
    /\ ch = [r \in Reqs |-> None]
    /\ ansFor = [r \in Reqs |-> None]
    /\ answered = {}

\* ask: ctx with the confirm timeout; go func() { ch <- confirm(ctx, ...) }
\* (store.go:433-439).  Fire is that timeout.
Start(r) ==
    /\ st[r] = "idle"
    /\ st' = [st EXCEPT ![r] = "waiting"]
    /\ g' = [g EXCEPT ![r] = "wantmu"]
    /\ UNCHANGED <<fired, cm, shown, inq, ch, ansFor, answered>>

Fire(r) ==
    /\ st[r] # "idle" /\ ~fired[r]
    /\ fired' = [fired EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<st, g, cm, shown, inq, ch, ansFor, answered>>

\* select (store.go:440); with both cases ready Go picks either.
Select(r) ==
    /\ st[r] = "waiting"
    /\ \/ /\ ch[r] # None
          /\ st' = [st EXCEPT ![r] = IF ch[r] = "yes" THEN "granted" ELSE "denied"]
       \/ /\ fired[r]
          /\ st' = [st EXCEPT ![r] = "timedout"]
    /\ UNCHANGED <<fired, g, cm, shown, inq, ch, ansFor, answered>>

\* Take the turn (unfixed: a mutex; fixed: a one-slot channel, skipped if
\* ctx ended); open tty; fixed: discard typeahead; print (confirm.go:59-85).
Take(r) ==
    /\ g[r] = "wantmu" /\ cm = None
    /\ IF Fixed /\ st[r] # "waiting"
         THEN /\ g' = [g EXCEPT ![r] = "exit"]
              /\ UNCHANGED <<cm, shown, inq>>
         ELSE /\ cm' = r
              /\ g' = [g EXCEPT ![r] = "reading"]
              /\ shown' = r
              /\ inq' = IF Fixed THEN <<>> ELSE inq
    /\ UNCHANGED <<st, fired, ch, ansFor, answered>>

\* ReadString returns a line (confirm.go:86); the answer goes on ch.
Read(r) ==
    /\ g[r] = "reading" /\ inq # <<>>
    /\ ch' = [ch EXCEPT ![r] = IF Head(inq).yes THEN "yes" ELSE "no"]
    /\ ansFor' = [ansFor EXCEPT ![r] = Head(inq).for]
    /\ inq' = Tail(inq)
    /\ cm' = None
    /\ g' = [g EXCEPT ![r] = "exit"]
    /\ UNCHANGED <<st, fired, shown, answered>>

\* The read deadline or, fixed, the request's end (confirm.go:77-80).
Deadline(r) ==
    /\ g[r] = "reading" /\ fired[r]
    /\ ch' = [ch EXCEPT ![r] = "err"]
    /\ cm' = None
    /\ g' = [g EXCEPT ![r] = "exit"]
    /\ UNCHANGED <<st, fired, shown, inq, ansFor, answered>>

\* The user answers the prompt on screen, once.
Type ==
    /\ shown # None /\ shown \notin answered /\ inq = <<>>
    /\ \E y \in BOOLEAN : inq' = Append(inq, [for |-> shown, yes |-> y])
    /\ answered' = answered \cup {shown}
    /\ UNCHANGED <<st, fired, g, cm, shown, ch, ansFor>>

Step(r) == Start(r) \/ Fire(r) \/ Select(r) \/ Take(r) \/ Read(r) \/ Deadline(r)

Settled == \A r \in Reqs : st[r] \notin {"idle", "waiting"} /\ g[r] = "exit"

Next == (\E r \in Reqs : Step(r)) \/ Type \/ (Settled /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ \A r \in Reqs : WF_vars(Step(r))

-----------------------------------------------------------------------------
\* A use is granted only on a yes typed in answer to that use's own
\* prompt.  Fails with Fixed = FALSE: a late answer to a prompt whose read
\* had given up stays in the tty queue and is read as the answer to the
\* next prompt.
ConsentForThisRequest ==
    \A r \in Reqs : st[r] = "granted" => ansFor[r] = r

\* A prompt is printed only for a request still waiting for its answer.
\* Fails with Fixed = FALSE: prompts queue on the confirmer's mutex behind
\* one another while their requests time out, so the user is asked about
\* uses that can no longer happen, and a request queued behind another can
\* never be granted.
NoStalePrompt ==
    [][\A r \in Reqs : (g[r] = "wantmu" /\ g'[r] = "reading") => st[r] = "waiting"]_vars

\* Every request settles and every confirm goroutine exits.
AllSettle == <>Settled
=============================================================================
