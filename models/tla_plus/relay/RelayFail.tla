------------------------------ MODULE RelayFail ------------------------------
(***************************************************************************)
(* Teardown of the privsep stream relay: framedConn.fail against stream   *)
(* registration (privsep/relay/conn.go), as bridgeFramed drives it in the  *)
(* long-lived transport role (privsep/relay/bridge.go).                    *)
(*                                                                         *)
(* fail (conn.go:161) closes c.closed, then under c.mu fails every stream  *)
(* in c.streams (waking its readers), then closes the socketpair file.     *)
(* A stream is registered under c.mu by openWithID (accepted real stream,  *)
(* :148), registerStream (session-side open, :244) or the read loop        *)
(* (peer open, :74).  bridgeFramed then writes the open (or open reply)    *)
(* on the socketpair and splices the stream: its relay->network copy       *)
(* blocks in stream.Read until data, fin, reset or fail.                   *)
(*                                                                         *)
(* Abstractions.  Each registrar registers one stream; the write succeeds  *)
(* iff the file is still open; once the file is closed the read loop is    *)
(* gone, so no peer frame can end a read any more.  Before that the peer   *)
(* may fin the stream at any moment (not fairly).                          *)
(*                                                                         *)
(* Fixed = TRUE is the code (PR #25; FALSE reproduces the counterexample   *)
(* in the code before it): fail marks the connection dead under c.mu in    *)
(* the same critical section as its loop, and registration refuses a dead  *)
(* connection.                                                             *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Regs, Fixed, None

VARIABLES
    rpc,      \* per registrar: reg, write, read, done
    mu,       \* c.mu holder
    streams,  \* registered streams (one per registrar)
    failed,   \* stream.fail ran on it (reset, peerFin, woken)
    fin,      \* the peer finished it (a frame the read loop delivered)
    closedCh, \* c.closed is closed
    dead,     \* Fixed: c.dead
    fileOpen, \* the socketpair file is open (the read loop runs)
    fpc       \* fail: idle, loop, close, done

vars == <<rpc, mu, streams, failed, fin, closedCh, dead, fileOpen, fpc>>

Init ==
    /\ rpc = [r \in Regs |-> "reg"]
    /\ mu = None
    /\ streams = {}
    /\ failed = [r \in Regs |-> FALSE]
    /\ fin = [r \in Regs |-> FALSE]
    /\ closedCh = FALSE /\ dead = FALSE /\ fileOpen = TRUE
    /\ fpc = "idle"

\* openWithID / registerStream / the read loop's flagOpen: under c.mu.
Register(r) ==
    /\ rpc[r] = "reg" /\ mu = None
    /\ IF Fixed /\ dead
         THEN rpc' = [rpc EXCEPT ![r] = "done"] /\ UNCHANGED streams
         ELSE /\ streams' = streams \cup {r}
              /\ rpc' = [rpc EXCEPT ![r] = "write"]
    /\ UNCHANGED <<mu, failed, fin, closedCh, dead, fileOpen, fpc>>

\* c.fw.write(id, flagOpen | flagOpenReply): fails on a closed file, and
\* the caller closes the real stream and gives up (bridge.go:72-80, 96-98).
WriteOpen(r) ==
    /\ rpc[r] = "write"
    /\ rpc' = [rpc EXCEPT ![r] = IF fileOpen THEN "read" ELSE "done"]
    /\ UNCHANGED <<mu, streams, failed, fin, closedCh, dead, fileOpen, fpc>>

\* spliceStream's io.Copy(real, fs) returns once fs.Read does (stream.go:63).
ReadEnds(r) ==
    /\ rpc[r] = "read"
    /\ failed[r] \/ fin[r]
    /\ rpc' = [rpc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<mu, streams, failed, fin, closedCh, dead, fileOpen, fpc>>

\* The peer sends fin or reset; only while the read loop runs.
PeerFin(r) ==
    /\ fileOpen /\ r \in streams /\ ~fin[r]
    /\ fin' = [fin EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<rpc, mu, streams, failed, closedCh, dead, fileOpen, fpc>>

\* fail: once.Do { close(c.closed); mu.Lock; fail each; mu.Unlock; f.Close }
FailStart ==
    /\ fpc = "idle"
    /\ closedCh' = TRUE
    /\ fpc' = "loop"
    /\ UNCHANGED <<rpc, mu, streams, failed, fin, dead, fileOpen>>

FailLoop ==
    /\ fpc = "loop" /\ mu = None
    /\ failed' = [r \in Regs |-> failed[r] \/ r \in streams]
    /\ dead' = Fixed
    /\ fpc' = "close"
    /\ UNCHANGED <<rpc, mu, streams, fin, closedCh, fileOpen>>

FailClose ==
    /\ fpc = "close"
    /\ fileOpen' = FALSE
    /\ fpc' = "done"
    /\ UNCHANGED <<rpc, mu, streams, failed, fin, closedCh, dead>>

Fail == FailStart \/ FailLoop \/ FailClose

RegStep(r) == Register(r) \/ WriteOpen(r) \/ ReadEnds(r)

AllDone == fpc = "done" /\ \A r \in Regs : rpc[r] = "done"

Next ==
    \/ \E r \in Regs : RegStep(r) \/ PeerFin(r)
    \/ Fail
    \/ (AllDone /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Fail) /\ \A r \in Regs : WF_vars(RegStep(r))

-----------------------------------------------------------------------------
\* Once the connection has failed, every stream a reader can block on has
\* been failed, so every reader is woken.
FailedReachesAll ==
    fpc = "done" => \A r \in Regs : rpc[r] = "read" => (failed[r] \/ fin[r])

\* Every splice ends: bridgeFramed's wg.Wait returns.
Termination == <>AllDone
=============================================================================
