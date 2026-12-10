----------------------------- MODULE MasterIdle -----------------------------
(***************************************************************************)
(* The connection master's hand-over at exit: master.Server Serve,         *)
(* serveOne, done, WaitIdle and Close (master/server.go), as               *)
(* cmd/noisesh/main.go drives them (:155-244), and the thin client's       *)
(* Connect and Run (master/client.go).                                     *)
(*                                                                         *)
(* The primary noisesh runs its own session; when it ends it calls         *)
(* WaitIdle, which returns once Server.active is 0, and then its deferred  *)
(* ms.Close() closes the listener and c.Close() closes the mux under any   *)
(* session still running.  The Serve goroutine accepts a connection and    *)
(* only then increments active (:86-93).  A thin client that has          *)
(* connected (queued in the listen backlog, or accepted) is not counted.   *)
(*                                                                         *)
(* Abstractions.  The listen backlog is a set; descriptor passing, the     *)
(* request record and the winch stream are one step "the master took the   *)
(* request".  A session ends at any moment while the mux is open; once the *)
(* mux is closed it fails.                                                 *)
(*                                                                         *)
(* Fixed = TRUE is the code (PR #24; FALSE reproduces the counterexample   *)
(* in the code before it): WaitIdle becomes Drain, which, under Server.mu, *)
(* waits for active = 0 and sets closing in the same critical section; the *)
(* increment in Serve checks closing under mu and hangs up without taking  *)
(* the request; the master acknowledges a request (an "accepted" record)   *)
(* only after counting it; and a thin client whose connection ends before  *)
(* that acknowledgement falls back to dialling directly, as it already     *)
(* does for ErrNoMaster.                                                   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Clients, Fixed, None

VARIABLES
    cst,      \* per thin client: idle, queued, accepted, serving, done,
              \* fellback (ran directly), failed (saw an error)
    active,   \* Server.active
    closing,  \* Fixed: Server.closing
    lopen,    \* the listener is open
    acc,      \* Serve: "accept" or "inc" (Accept returned, before active++)
    cur,      \* the connection Serve accepted
    main,     \* the primary: session, wait, closems, closemux, exit
    muxOpen   \* the primary's mux connection

vars == <<cst, active, closing, lopen, acc, cur, main, muxOpen>>

Init ==
    /\ cst = [c \in Clients |-> "idle"]
    /\ active = 0 /\ closing = FALSE /\ lopen = TRUE
    /\ acc = "accept" /\ cur = None
    /\ main = "session" /\ muxOpen = TRUE

\* master.Connect: the dial succeeds while the listener is open.  After
\* the socket is gone the dial fails with ENOENT: ErrNoMaster, fall back.
Connect(c) ==
    /\ cst[c] = "idle"
    /\ cst' = [cst EXCEPT ![c] = IF lopen THEN "queued" ELSE "fellback"]
    /\ UNCHANGED <<active, closing, lopen, acc, cur, main, muxOpen>>

\* s.l.AcceptUnix() (server.go:72).
Accept ==
    /\ acc = "accept" /\ lopen
    /\ \E c \in Clients :
         /\ cst[c] = "queued"
         /\ cst' = [cst EXCEPT ![c] = "accepted"]
         /\ cur' = c
    /\ acc' = "inc"
    /\ UNCHANGED <<active, closing, lopen, main, muxOpen>>

\* s.mu.Lock(); s.active++ (server.go:86-93); go serveOne.
Inc ==
    /\ acc = "inc"
    /\ IF Fixed /\ closing
         THEN \* hang up before reading the request: the client falls back
              /\ cst' = [cst EXCEPT ![cur] = "fellback"]
              /\ UNCHANGED active
         ELSE /\ cst' = [cst EXCEPT ![cur] = "serving"]
              /\ active' = active + 1
    /\ acc' = "accept" /\ cur' = None
    /\ UNCHANGED <<closing, lopen, main, muxOpen>>

\* serveOne's session ends; deferred s.done() decrements active.
SessionEnds(c) ==
    /\ cst[c] = "serving"
    /\ cst' = [cst EXCEPT ![c] = IF muxOpen THEN "done" ELSE "failed"]
    /\ active' = active - 1
    /\ UNCHANGED <<closing, lopen, acc, cur, main, muxOpen>>

\* The primary's session.Run returns; waitMaster() (main.go:243).
PrimaryEnds ==
    /\ main = "session"
    /\ main' = "wait"
    /\ UNCHANGED <<cst, active, closing, lopen, acc, cur, muxOpen>>

\* WaitIdle returns when active = 0.  Fixed: Drain (server.go:117-133) sets
\* closing in the same critical section.
Waited ==
    /\ main = "wait" /\ active = 0
    /\ closing' = Fixed
    /\ main' = "closems"
    /\ UNCHANGED <<cst, active, lopen, acc, cur, muxOpen>>

\* Deferred ms.Close() (main.go:205): the listener closes; connections in
\* the backlog are reset.  Unfixed, the thin client reports "connection
\* lost"; fixed, it saw no acknowledgement and falls back.
CloseMs ==
    /\ main = "closems"
    /\ lopen' = FALSE
    /\ cst' = [c \in Clients |-> IF cst[c] = "queued"
                                   THEN IF Fixed THEN "fellback" ELSE "failed"
                                   ELSE cst[c]]
    /\ main' = "closemux"
    /\ UNCHANGED <<active, closing, acc, cur, muxOpen>>

\* Deferred c.Close() (main.go:185): the mux closes under any session.
CloseMux ==
    /\ main = "closemux"
    /\ muxOpen' = FALSE
    /\ main' = "exit"
    /\ UNCHANGED <<cst, active, closing, lopen, acc, cur>>

\* The process exits: a connection accepted and not yet counted dies.
Exit ==
    /\ main = "exit"
    /\ cst' = [c \in Clients |-> IF cst[c] = "accepted"
                                   THEN IF Fixed THEN "fellback" ELSE "failed"
                                   ELSE cst[c]]
    /\ main' = "gone"
    /\ UNCHANGED <<active, closing, lopen, acc, cur, muxOpen>>

Settled == main = "gone" /\ \A c \in Clients : cst[c] \in {"done", "fellback", "failed"}

Next ==
    \/ \E c \in Clients : Connect(c) \/ SessionEnds(c)
    \/ Accept \/ Inc \/ PrimaryEnds \/ Waited \/ CloseMs \/ CloseMux \/ Exit
    \/ (Settled /\ UNCHANGED vars)

\* After the process is gone a serving session is cut off too.
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

-----------------------------------------------------------------------------
\* Every thin client either runs its command to the end on the master or
\* runs it directly; none sees a spurious failure.
NoSpuriousFailure == \A c \in Clients : cst[c] # "failed"

\* No session is still running on the master when it exits.
NoSessionCutOff == main = "gone" => \A c \in Clients : cst[c] # "serving"
=============================================================================
