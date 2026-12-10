------------------------------ MODULE Coalescer ------------------------------
(***************************************************************************)
(* The in-band mux's send coalescer as on phase5-interactive-v2 (#14):     *)
(* mux/inbandmux/mux.go enqueueLocked, enqueueChannelLocked, queuedLocked, *)
(* sendLoop, flushRecords, buildRecordLocked, drainChannels.               *)
(*                                                                         *)
(* Application goroutines enqueue frames under Mux.mu onto the control     *)
(* queue or a channel's queue (listing the channel on hot or bulk), set    *)
(* urgent for a mux.FlushesNow kind and kick the sendLoop (a channel of    *)
(* capacity 1, sent without blocking).  The sendLoop is the only goroutine *)
(* that builds and writes records.                                         *)
(*                                                                         *)
(* Abstractions.  A frame is [ch, seq, sz, urg]; sizes are in units with   *)
(* the batch header counted as 0, so a record holds Cap units and at most  *)
(* MaxF frames.  Sequence numbers wrap modulo M (M exceeds any queue       *)
(* length), enough to catch a lost, duplicated or reordered frame.  One    *)
(* hot channel "H" (the session channel); bulk channels BulkChans each    *)
(* queue BulkFrames frames: data of BulkSz units, the last an EOF (1 unit, *)
(* urgent).  The control queue gets CtrlFrames urgent frames (ping).  With *)
(* HotSat the hot producer never stops (it refills whenever its queue is   *)
(* below K), which is a saturating `yes` on the session channel.  The     *)
(* collection timer may fire at any moment once armed (fairly only if      *)
(* TimerFair).  Producers act at any moment and are not fair.  Flush and   *)
(* close are not modelled here.  Rekey frames and the rekey budget are     *)
(* omitted (they ride in a record and change no queue).                    *)
(*                                                                         *)
(* Variant "strict" is #14 as pushed: ctrl, hot, bulk in strict priority.  *)
(* Variant "owed" is the agreed fix: after a record that left bulk         *)
(* non-empty and carried no bulk frame, ctrl and hot get only              *)
(* Cap - size(head frame of bulk[0]) units and MaxF-1 frames, then bulk    *)
(* drains, then ctrl and hot top up the remaining room.                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Variant, Cap, MaxF, BulkChans, BulkFrames, BulkSz, CtrlFrames,
          HotSat, HotFrames, K, M, TimerFair

Chans  == {"H"} \cup BulkChans
Queues == {"ctrl"} \cup Chans

VARIABLES
    outq,      \* Queues -> Seq(Frame): ctrl and each channel's outq
    hot, bulk, \* the coalescer's channel lists
    listed,    \* channel.listed
    urgent,    \* Mux.urgent
    kick,      \* Mux.kick holds a token
    armed,     \* the collection timer is set (timerC non-nil)
    fired,     \* ... and has fired
    owed,      \* "owed" variant: bulk was skipped by the last record
    left,      \* frames each producer has still to enqueue
    nseq,      \* next sequence number per queue
    expect,    \* next sequence number the receiver must see per queue
    fifoOK,    \* no frame was lost, duplicated or reordered so far
    pc,        \* sendLoop: sel, k1, fb (build), fw (write), k2
    all,       \* flushRecords(all)
    ret,       \* where flushRecords returns to
    rec,       \* the record built and not yet written
    more,      \* flushRecords' more
    bulkAtBuild, \* bulk was non-empty when rec was built
    streak,    \* records in a row written while bulk waited with no bulk frame
    hstreak,   \* the same for the hot list and hot frames
    hotAtBuild, \* hot was non-empty when rec was built
    sentBulk,  \* the last record written carried a bulk frame
    pend       \* Mux.pendBytes: every queued unit

vars == <<outq, hot, bulk, listed, urgent, kick, armed, fired, owed, left,
          nseq, expect, fifoOK, pc, all, ret, rec, more, bulkAtBuild, streak,
          hstreak, hotAtBuild, sentBulk, pend>>

RECURSIVE SumSz(_)
SumSz(q) == IF q = <<>> THEN 0 ELSE Head(q).sz + SumSz(Tail(q))

RECURSIVE SumQ(_)
SumQ(cs) == IF cs = {} THEN 0
            ELSE LET c == CHOOSE x \in cs : TRUE IN SumSz(outq[c]) + SumQ(cs \ {c})

Init ==
    /\ outq = [q \in Queues |-> <<>>]
    /\ hot = <<>> /\ bulk = <<>>
    /\ listed = [c \in Chans |-> FALSE]
    /\ urgent = FALSE /\ kick = FALSE /\ armed = FALSE /\ fired = FALSE
    /\ owed = FALSE
    /\ left = [q \in Queues |-> CASE q = "ctrl" -> CtrlFrames
                                  [] q = "H"    -> HotFrames
                                  [] OTHER      -> BulkFrames]
    /\ nseq = [q \in Queues |-> 0]
    /\ expect = [q \in Queues |-> 0]
    /\ fifoOK = TRUE
    /\ pc = "sel" /\ all = FALSE /\ ret = "sel" /\ rec = <<>> /\ more = FALSE
    /\ bulkAtBuild = FALSE /\ streak = 0 /\ sentBulk = FALSE
    /\ hstreak = 0 /\ hotAtBuild = FALSE
    /\ pend = 0

-----------------------------------------------------------------------------
(* Producers: enqueueLocked / enqueueChannelLocked + queuedLocked, under mu. *)

Enq(q, sz, urg) ==
    /\ outq' = [outq EXCEPT ![q] = Append(@, [ch |-> q, seq |-> nseq[q], sz |-> sz, urg |-> urg])]
    /\ nseq' = [nseq EXCEPT ![q] = (@ + 1) % M]
    /\ pend' = pend + sz
    /\ IF q # "ctrl" /\ ~listed[q]
         THEN /\ listed' = [listed EXCEPT ![q] = TRUE]
              /\ IF q = "H" THEN hot' = Append(hot, q) /\ UNCHANGED bulk
                            ELSE bulk' = Append(bulk, q) /\ UNCHANGED hot
         ELSE UNCHANGED <<listed, hot, bulk>>
    /\ urgent' = (urgent \/ urg)
    /\ kick' = TRUE

ProduceHot ==
    /\ HotSat \/ left["H"] > 0
    /\ Len(outq["H"]) < K
    /\ Enq("H", 1, FALSE)
    /\ left' = IF HotSat THEN left ELSE [left EXCEPT !["H"] = @ - 1]

ProduceBulk(c) ==
    /\ left[c] > 0
    /\ IF left[c] = 1 THEN Enq(c, 1, TRUE) ELSE Enq(c, BulkSz, FALSE)
    /\ left' = [left EXCEPT ![c] = @ - 1]

ProduceCtrl ==
    /\ left["ctrl"] > 0
    /\ Enq("ctrl", 1, TRUE)
    /\ left' = [left EXCEPT !["ctrl"] = @ - 1]

Produce ==
    /\ \/ ProduceHot \/ ProduceCtrl \/ \E c \in BulkChans : ProduceBulk(c)
    /\ UNCHANGED <<armed, fired, owed, expect, fifoOK, pc, all, ret, rec, more,
                   bulkAtBuild, streak, sentBulk, hstreak, hotAtBuild>>

-----------------------------------------------------------------------------
(* buildRecordLocked, functionally over a builder b.                        *)

RECURSIVE Fit(_, _, _, _, _)
Fit(q, size, cnt, B, F) ==
    IF q = <<>> \/ cnt >= F \/ size + Head(q).sz > B THEN 0
    ELSE 1 + Fit(Tail(q), size + Head(q).sz, cnt + 1, B, F)

\* take: the leading frames of queue c that fit budget B units, F frames.
TakeQ(b, c, B, F) ==
    LET q == b.outq[c]
        n == Fit(q, b.size, Len(b.items), B, F)
        t == SubSeq(q, 1, n)
    IN [b EXCEPT !.items = @ \o t, !.size = @ + SumSz(t),
                 !.outq = [@ EXCEPT ![c] = SubSeq(q, n + 1, Len(q))]]

\* drainChannels over list l ("hot" or "bulk").
RECURSIVE Drain(_, _, _, _)
Drain(b, l, B, F) ==
    IF b[l] = <<>> THEN b
    ELSE LET c  == Head(b[l])
             b2 == TakeQ(b, c, B, F)
         IN IF b2.outq[c] # <<>>
              THEN [b2 EXCEPT ![l] = Tail(@) \o <<c>>]
              ELSE Drain([b2 EXCEPT ![l] = Tail(@),
                                    !.listed = [@ EXCEPT ![c] = FALSE]], l, B, F)

Strict(b) ==
    Drain(Drain(TakeQ(b, "ctrl", Cap, MaxF), "hot", Cap, MaxF), "bulk", Cap, MaxF)

Owed(b) ==
    LET hb == Cap - Head(b.outq[Head(b.bulk)]).sz
        b1 == Drain(TakeQ(b, "ctrl", hb, MaxF - 1), "hot", hb, MaxF - 1)
        b2 == Drain(b1, "bulk", Cap, MaxF)
    IN Drain(TakeQ(b2, "ctrl", Cap, MaxF), "hot", Cap, MaxF)

Builder == [outq |-> outq, hot |-> hot, bulk |-> bulk, listed |-> listed,
            items |-> <<>>, size |-> 0]

Build == IF Variant = "owed" /\ owed THEN Owed(Builder) ELSE Strict(Builder)

HasBulk(r) == \E i \in 1..Len(r) : r[i].ch \in BulkChans

-----------------------------------------------------------------------------
(* sendLoop.                                                                *)

SelKick ==
    /\ pc = "sel" /\ kick
    /\ kick' = FALSE /\ pc' = "k1"
    /\ UNCHANGED <<outq, hot, bulk, listed, urgent, armed, fired, owed, left,
                   nseq, expect, fifoOK, all, ret, rec, more, bulkAtBuild,
                   streak, sentBulk, hstreak, hotAtBuild, pend>>

SelTimer ==
    /\ pc = "sel" /\ armed /\ fired
    /\ armed' = FALSE /\ fired' = FALSE
    /\ all' = TRUE /\ ret' = "sel" /\ pc' = "fb"
    /\ UNCHANGED <<outq, hot, bulk, listed, urgent, kick, owed, left, nseq,
                   expect, fifoOK, rec, more, bulkAtBuild, streak, sentBulk, hstreak, hotAtBuild, pend>>

\* case <-m.kick: read and clear urgent, full; flush now if either.
K1 ==
    /\ pc = "k1"
    /\ urgent' = FALSE
    /\ IF urgent \/ pend >= Cap
         THEN /\ armed' = FALSE /\ fired' = FALSE   \* stopTimer
              /\ all' = urgent /\ ret' = "k2" /\ pc' = "fb"
         ELSE /\ pc' = "k2"
              /\ UNCHANGED <<armed, fired, all, ret, pend>>
    /\ UNCHANGED <<outq, hot, bulk, listed, kick, owed, left, nseq, expect,
                   fifoOK, rec, more, bulkAtBuild, streak, sentBulk, hstreak, hotAtBuild, pend>>

\* have := pendBytes > 0; arm the timer if unset.
K2 ==
    /\ pc = "k2"
    /\ armed' = (armed \/ pend > 0)
    /\ pc' = "sel"
    /\ UNCHANGED <<outq, hot, bulk, listed, urgent, kick, fired, owed, left,
                   nseq, expect, fifoOK, all, ret, rec, more, bulkAtBuild,
                   streak, sentBulk, hstreak, hotAtBuild, pend>>

\* flushRecords, under mu: return, or build one record.
FB ==
    /\ pc = "fb"
    /\ IF ~all /\ pend < Cap
         THEN /\ pc' = ret
              /\ UNCHANGED <<outq, hot, bulk, listed, urgent, owed, rec, more,
                             bulkAtBuild, hotAtBuild, pend>>
         ELSE LET b == Build IN
              IF b.items = <<>>
                THEN /\ pc' = ret
                     /\ UNCHANGED <<outq, hot, bulk, listed, urgent, owed, rec,
                                    more, bulkAtBuild, hotAtBuild, pend>>
                ELSE /\ outq' = b.outq /\ hot' = b.hot /\ bulk' = b.bulk
                     /\ listed' = b.listed
                     /\ rec' = b.items
                     /\ more' = (pend - b.size > 0)
                     /\ pend' = pend - b.size
                     /\ urgent' = IF pend - b.size > 0 THEN urgent ELSE FALSE
                     /\ owed' = (b.bulk # <<>> /\ ~HasBulk(b.items))
                     /\ bulkAtBuild' = (bulk # <<>>)
                     /\ hotAtBuild' = (hot # <<>>)
                     /\ pc' = "fw"
    /\ UNCHANGED <<kick, armed, fired, left, nseq, expect, fifoOK, all, ret,
                   streak, sentBulk, hstreak>>

\* Encrypt and WriteRecord, without mu: the receiver sees rec in order.
Sub(c) == SelectSeq(rec, LAMBDA f : f.ch = c)

FW ==
    /\ pc = "fw"
    /\ fifoOK' = (fifoOK /\ \A c \in Queues :
                     \A i \in 1..Len(Sub(c)) : Sub(c)[i].seq = (expect[c] + i - 1) % M)
    /\ expect' = [c \in Queues |-> (expect[c] + Len(Sub(c))) % M]
    /\ streak' = IF bulkAtBuild /\ ~HasBulk(rec) THEN streak + 1 ELSE 0
    /\ sentBulk' = HasBulk(rec)
    /\ hstreak' = IF hotAtBuild /\ \A i \in 1..Len(rec) : rec[i].ch # "H" THEN hstreak + 1 ELSE 0
    /\ rec' = <<>>
    /\ pc' = IF more THEN "fb" ELSE ret
    /\ UNCHANGED <<outq, hot, bulk, listed, urgent, kick, armed, fired, owed,
                   left, nseq, all, ret, more, bulkAtBuild, hotAtBuild, pend>>

Fire ==
    /\ armed /\ ~fired
    /\ fired' = TRUE
    /\ UNCHANGED <<outq, hot, bulk, listed, urgent, kick, armed, owed, left,
                   nseq, expect, fifoOK, pc, all, ret, rec, more, bulkAtBuild,
                   streak, sentBulk, hstreak, hotAtBuild, pend>>

SendLoop == SelKick \/ SelTimer \/ K1 \/ K2 \/ FB \/ FW

Next == SendLoop \/ Fire \/ Produce

\* With every producer finished and everything sent, sendLoop blocks in
\* select: an idle mux, not a deadlock.  A state with frames queued, no
\* kick and no timer is NOT idle: TLC reports it as a deadlock (a frame
\* stranded by a lost wakeup).
Idle == /\ pc = "sel" /\ ~kick /\ ~armed /\ pend = 0 /\ ~HotSat
        /\ \A q \in Queues : left[q] = 0

Spec ==
    /\ Init /\ [][Next \/ (Idle /\ UNCHANGED vars)]_vars
    /\ WF_vars(SendLoop)
    /\ IF TimerFair THEN WF_vars(Fire) ELSE TRUE

-----------------------------------------------------------------------------
\* (1) Per queue FIFO: nothing lost, duplicated or reordered on the wire.
FifoOK == fifoOK

\* A channel is listed exactly when it has queued frames, and only once.
PendCounts == pend = SumQ(Queues)

ListsConsistent ==
    /\ \A c \in Chans : listed[c] <=> outq[c] # <<>>
    /\ \A c \in Chans :
          Cardinality({i \in 1..Len(hot) : hot[i] = c})
          + Cardinality({i \in 1..Len(bulk) : bulk[i] = c}) = IF listed[c] THEN 1 ELSE 0

\* (4), bounded: no two records in a row skip a waiting bulk list.
BulkStreak == streak <= 1

\* The session channel waits at most one record (the owed record a
\* record-sized bulk frame fills alone).
HotStreak == hstreak <= 1

\* (4) as liveness: a waiting bulk list is served.
BulkServed == (bulk # <<>>) ~> sentBulk

\* (2)/(3): an urgent frame leaves without the clock (run with TimerFair
\* FALSE, so the timer may never fire).
UrgentQueued == \/ \E q \in Queues : \E i \in 1..Len(outq[q]) : outq[q][i].urg
                \/ \E i \in 1..Len(rec) : rec[i].urg
UrgentLeaves == UrgentQueued ~> ~UrgentQueued

\* (2)/(3) as safety: an urgent frame waiting in a queue always has the
\* sendLoop on a path that sends it without the clock: a kick pending (the
\* enqueue left one), the kick being handled, or a flush of everything in
\* progress.  None of those steps waits for the timer.
UrgentNotStranded ==
    (\E q \in Queues : \E i \in 1..Len(outq[q]) : outq[q][i].urg)
        => kick \/ pc = "k1" \/ (pc \in {"fb", "fw"} /\ all)
=============================================================================
