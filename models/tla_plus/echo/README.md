# echo: echo_ack placement in the data stream

## EchoAck.tla — PR #16 (phase5-echo) at 004cf83: `mux/echo.go`, `mux/inbandmux/channel.go`

**Modelled.** The sender putting data and echo_ack (with `Out`, the data
bytes queued before it) on the channel's one ordered queue under the mux
lock; the in-order wire (per-queue FIFO is what Coalescer.tla checks);
the receiver's dispatch under `m.mu` (data to `rbuf` and
`EchoMarks.Data`; an echo_ack, while readable, broadcasts the cond and
goes to `EchoMarks.Arrived`, which checks `Out = received` and runs
`Mark`: stale sequence dropped, later markers superseded, the list capped
at MaxEchoMarks); the reader's `ReadEchoAck` loop (wait on the cond while
nothing is buffered and no marker is ready, read capped at the next
marker, report the newest marker passed); `CloseRead` (`Reset`).

**Abstracted.** Sizes in units; the sender's input sequence may repeat or
grow; MaxEchoMarks small. The reader's wait is explicit: it runs again
only after a Broadcast, so a change that should wake it but does not
shows up as a liveness failure.

**Checked.** `P1P2` (each reported ack comes when the reader has read
exactly the `Out` its sender named, and reported sequences strictly
increase), `NoViolation` (no protocol error on an ordered channel, also
after `CloseRead`: P3), `MarksOrdered`, `Drained` (no lost wakeup: the
reader drains every byte and every marker).

| configuration | result |
|---|---|
| EchoAck | ok (9k states): no counterexample to P1-P3 or lost wakeup |
| EchoAckCloseRead | ok (9k states) |
