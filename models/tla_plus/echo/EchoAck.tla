------------------------------ MODULE EchoAck ------------------------------
(***************************************************************************)
(* echo_ack placement in a channel's data stream, PR #16 (phase5-echo)     *)
(* at 004cf83: mux/echo.go (EchoMarks) and the in-band channel             *)
(* (mux/inbandmux/channel.go read, EchoAck; mux.go dispatch of EchoAck).   *)
(*                                                                         *)
(* Sender: data and echo_ack go onto the channel's one ordered queue under *)
(* the mux lock; an echo_ack carries Out = the data bytes queued before    *)
(* it.  The queue reaches the peer in order (Coalescer.tla checks that     *)
(* per-queue FIFO), so the wire here is a FIFO.  Receiver, under m.mu:    *)
(* data goes to rbuf and EchoMarks.Data; an echo_ack, while readable,      *)
(* broadcasts the channel's cond and goes to EchoMarks.Arrived (Out must   *)
(* equal the data received, else a protocol violation).  The reader calls  *)
(* ReadEchoAck in a loop: it waits on the cond while rbuf is empty and no  *)
(* marker is ready, caps its read at the next marker, and reports the      *)
(* newest marker it passed.  CloseRead resets the marks.                   *)
(*                                                                         *)
(* The reader's wait is explicit (rstate = "wait" until a Broadcast), so a *)
(* change that makes it runnable without a Broadcast shows up as a lost    *)
(* wakeup (the Drained liveness property fails).                          *)
(*                                                                         *)
(* Abstractions: sizes in units; the sender's input sequence may repeat    *)
(* (a duplicate ack) or grow; MaxMarks is MaxEchoMarks made small.         *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS MaxData, MaxAcks, MaxMarks, ReadSize, WithCloseRead

VARIABLES
    queued, sseq, acks,       \* sender: data queued, last seq, acks sent
    wire,                     \* in-order frames to the receiver
    outOf,                    \* ghost: seq -> the Out its first ack named
    readable, rbuf, received, rd, newest, marks,   \* receiver (EchoMarks)
    violation,                \* Arrived returned a protocol error
    rstate,                   \* reader: run, wait, closed
    lastReported,             \* newest seq ReadEchoAck reported
    p1ok                      \* every report came at read = its Out

vars == <<queued, sseq, acks, wire, outOf, readable, rbuf, received, rd,
          newest, marks, violation, rstate, lastReported, p1ok>>

Init ==
    /\ queued = 0 /\ sseq = 0 /\ acks = 0 /\ wire = <<>>
    /\ outOf = [s \in 1..MaxAcks |-> 0]
    /\ readable = TRUE /\ rbuf = 0 /\ received = 0 /\ rd = 0 /\ newest = 0
    /\ marks = <<>> /\ violation = FALSE
    /\ rstate = "run" /\ lastReported = 0 /\ p1ok = TRUE

-----------------------------------------------------------------------------
(* Sender: channel.write and channel.EchoAck under m.mu.                    *)

SendData ==
    /\ queued < MaxData
    /\ queued' = queued + 1
    /\ wire' = Append(wire, [k |-> "data", n |-> 1])
    /\ UNCHANGED <<sseq, acks, outOf, readable, rbuf, received, rd, newest,
                   marks, violation, rstate, lastReported, p1ok>>

SendAck ==
    /\ acks < MaxAcks
    /\ \E s \in {sseq, sseq + 1} \ {0} :
         /\ s <= MaxAcks
         /\ sseq' = s
         /\ wire' = Append(wire, [k |-> "ack", seq |-> s, out |-> queued])
         /\ outOf' = IF s > sseq THEN [outOf EXCEPT ![s] = queued] ELSE outOf
    /\ acks' = acks + 1
    /\ UNCHANGED <<queued, readable, rbuf, received, rd, newest, marks,
                   violation, rstate, lastReported, p1ok>>

-----------------------------------------------------------------------------
(* EchoMarks.Mark (echo.go): drop a stale seq; supersede markers at or     *)
(* after the new position; cap at MaxMarks by replacing the last.           *)

RECURSIVE Keep(_, _)
Keep(ms, at) == IF ms # <<>> /\ ms[Len(ms)].at >= at
                  THEN Keep(SubSeq(ms, 1, Len(ms) - 1), at) ELSE ms

Mark(at0, s) ==
    LET at == IF at0 > rd THEN at0 ELSE rd
        kept == Keep(marks, at)
    IN IF Len(kept) >= MaxMarks
         THEN [kept EXCEPT ![Len(kept)] = [at |-> at, seq |-> s]]
         ELSE Append(kept, [at |-> at, seq |-> s])

\* dispatchLocked: one frame, under m.mu.  Broadcast wakes the reader.
Dispatch ==
    /\ wire # <<>>
    /\ LET f == Head(wire) IN
       /\ wire' = Tail(wire)
       /\ IF f.k = "data"
            THEN IF readable
                   THEN /\ rbuf' = rbuf + f.n /\ received' = received + f.n
                        /\ rstate' = IF rstate = "wait" THEN "run" ELSE rstate
                        /\ UNCHANGED <<newest, marks, violation>>
                   ELSE UNCHANGED <<rbuf, received, rstate, newest, marks, violation>>
            ELSE IF ~readable
              THEN UNCHANGED <<rbuf, received, rstate, newest, marks, violation>>
              ELSE /\ rstate' = IF rstate = "wait" THEN "run" ELSE rstate
                   /\ UNCHANGED <<rbuf, received>>
                   /\ IF f.out # received
                        THEN violation' = TRUE /\ UNCHANGED <<newest, marks>>
                        ELSE /\ UNCHANGED violation
                             /\ IF f.seq <= newest
                                  THEN UNCHANGED <<newest, marks>>
                                  ELSE /\ newest' = f.seq
                                       /\ marks' = Mark(f.out, f.seq)
    /\ UNCHANGED <<queued, sseq, acks, outOf, readable, rd, lastReported, p1ok>>

-----------------------------------------------------------------------------
(* The reader: ReadEchoAck in a loop (channel.go read, marked = TRUE).      *)

Ready == marks # <<>> /\ marks[1].at = rd

Limit(n) == IF marks # <<>> /\ marks[1].at - rd < n THEN marks[1].at - rd ELSE n

RECURSIVE Pop(_, _, _)
\* EchoMarks.Consumed: drop markers at or before r; the last dropped is
\* reported (sequences increase along the list).
Pop(ms, r, s) == IF ms # <<>> /\ ms[1].at <= r THEN Pop(Tail(ms), r, ms[1].seq)
                 ELSE [ms |-> ms, seq |-> s]

ReadStep ==
    /\ rstate = "run"
    /\ IF rbuf = 0 /\ ~Ready
         THEN \* cond.Wait (EOF and close are not modelled: the reader waits)
              /\ rstate' = "wait"
              /\ UNCHANGED <<rbuf, rd, marks, lastReported, p1ok>>
         ELSE LET n  == IF rbuf < Limit(ReadSize) THEN rbuf ELSE Limit(ReadSize)
                  r2 == rd + n
                  pp == Pop(marks, r2, 0)
              IN /\ rbuf' = rbuf - n /\ rd' = r2 /\ marks' = pp.ms
                 /\ IF pp.seq # 0
                      THEN /\ lastReported' = pp.seq
                           /\ p1ok' = (p1ok /\ r2 = outOf[pp.seq] /\ pp.seq > lastReported)
                      ELSE UNCHANGED <<lastReported, p1ok>>
                 /\ UNCHANGED rstate
    /\ UNCHANGED <<queued, sseq, acks, wire, outOf, readable, received, newest,
                   violation>>

\* CloseRead: EOR, buffers reset, EchoMarks.Reset.
CloseRead ==
    /\ WithCloseRead /\ readable /\ rstate # "closed"
    /\ readable' = FALSE /\ rbuf' = 0 /\ marks' = <<>> /\ rd' = received
    /\ rstate' = "closed"
    /\ UNCHANGED <<queued, sseq, acks, wire, outOf, received, newest,
                   violation, lastReported, p1ok>>

\* Quiescent: the sender is done, the wire empty, and the reader waits with
\* nothing to read (or has closed). A waiting reader with data or a ready
\* marker is not quiescent: TLC reports that as a deadlock (lost wakeup).
Quiet == /\ queued = MaxData /\ acks = MaxAcks /\ wire = <<>>
         /\ \/ rstate = "closed"
            \/ rstate = "wait" /\ rbuf = 0 /\ ~Ready

Next == SendData \/ SendAck \/ Dispatch \/ ReadStep \/ CloseRead
        \/ (Quiet /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Dispatch) /\ WF_vars(ReadStep)

-----------------------------------------------------------------------------
\* P1 and P2: each reported ack comes at read = the Out its sender named,
\* and reported sequences strictly increase.
P1P2 == p1ok
\* No protocol violation on an ordered channel, also after CloseRead (P3).
NoViolation == ~violation
\* Markers stay ordered by position and by sequence, both strictly.
MarksOrdered == \A i \in 1..Len(marks) - 1 :
                    marks[i].at < marks[i+1].at /\ marks[i].seq < marks[i+1].seq
\* No lost wakeup: once the wire is empty, the reader drains every byte and
\* every marker (unless it closed its read side).
Drained == <>[](wire = <<>> => (rstate = "closed" \/ (rbuf = 0 /\ marks = <<>>)))
=============================================================================
