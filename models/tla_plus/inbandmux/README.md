# inbandmux: the send coalescer

## Coalescer.tla — `mux/inbandmux/mux.go` as of PR #14 (phase5-interactive-v2)

**Modelled.** Application goroutines enqueueing under `Mux.mu` onto the
control queue or a channel's queue (`enqueueLocked`,
`enqueueChannelLocked`, `queuedLocked`: list the channel on hot or bulk,
set `urgent` for a `mux.FlushesNow` kind, kick); `sendLoop`'s select over
the kick (capacity 1), the collection timer and its re-arm; `flushRecords`
building one record under `mu` and writing it without; `buildRecordLocked`
and `drainChannels` with the rotation.

**Abstracted.** Frame sizes in units with the batch header as 0; sequence
numbers modulo M; one hot channel; bulk channels each send data then an
(urgent) EOF; a saturating hot producer (`HotSat`) refills whenever its
queue is short. The timer may fire at any moment once armed, fairly only
if `TimerFair`. Flush, close and rekey are not modelled here. Nor is
the cap on unread replies to the peer (`MaxQueuedControl`, PR #46): below
it a reply is enqueued exactly like any control frame, and at it the
connection fails, which is a close; the model's `CtrlFrames` stays far
below the cap.

**Checked.** `FifoOK` (per queue: nothing lost, duplicated or reordered on
the wire), `ListsConsistent` (a channel is listed exactly when it has
frames, once), `BulkStreak` / `HotStreak` (no two records in a row skip a
waiting bulk list; the session channel waits at most one record),
`UrgentNotStranded` (an urgent frame waiting in a queue always has the
sendLoop on a path that sends it without the clock: a kick pending, the
kick being handled, or a flush of everything in progress), `PendCounts`
(`pendBytes` equals the queued bytes). The liveness forms (`BulkServed`,
`UrgentLeaves`) are in the spec too, but TLC's liveness checking was
too slow on this spec for CI; the bounded safety forms above imply them. Stranded frames would show
as a deadlock.

| configuration | variant | result |
|---|---|---|
| CoalescerStrict | #14 before the fix (strict priority) | **violation BulkStreak** |
| CoalescerOwed | #14 with bulkOwed, saturating hot, 2 bulk channels | ok (34k states) |
| CoalescerUrgent | bulkOwed, no clock | ok (8k states) |
| CoalescerStrictUrgent | strict, no clock | ok (8k states) |

**Finding (real, fixed on #14).** Under strict priority (ctrl, hot, bulk)
a session channel that refills its queue before every record build
starves every bulk channel (forwards, file transfers): `drainChannels`
over bulk always gets `take() = 0` and only rotates. Trace: H queues a
frame, B1 queues a full-record frame, the record takes H's frame, H
refills, the next record takes H's again, and so on. A fixed byte share
for bulk does not help when the head bulk frame is record-sized. The fix
(`bulkOwed`, agreed with the #14 owner): after a record that skipped a
waiting bulk list, ctrl and hot get only `recordPlaintext - len(head bulk
frame)` and one frame less, bulk drains, then ctrl and hot top up.
