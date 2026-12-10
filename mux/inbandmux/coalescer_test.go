package inbandmux

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

// These tests drive the coalescer's queues (enqueueChannelLocked,
// buildRecordLocked, drainChannels) directly, record by record, with no
// goroutines and no clock, and check the queue invariants the TLA+ model
// of inbandmux also states:
//   - FIFO per channel: every frame queued on a channel leaves exactly
//     once, in queue order;
//   - a control frame leaves in the first record built after it is queued
//     unless the control frames queued before it fill that record;
//   - no starvation: a bulk channel with queued frames gets one within a
//     bounded number of records, even while the session channel refills
//     every record.

// testRecord is a small record so the edge cases need few frames.
const testRecord = 1 << 10

// coalescer is a Mux with only the coalescer's state.
func coalescer(record int) *Mux {
	return &Mux{recordPlaintext: record, channels: map[uint32]*channel{}}
}

func (m *Mux) testChannel(id uint32, typ string) *channel {
	ch := &channel{m: m, id: id, peerID: id, typ: typ}
	m.channels[id] = ch
	return ch
}

// seqData is a data frame on ch whose payload starts with seq and whose
// encoding is exactly size bytes or, where CBOR's length header makes
// that size impossible, the largest below it.
func seqData(t *testing.T, ch uint32, seq uint32, size int) *frame.Data {
	t.Helper()
	var best *frame.Data
	for n := 4; ; n++ {
		p := make([]byte, n)
		binary.BigEndian.PutUint32(p, seq)
		f := &frame.Data{Ch: ch, Bytes: p}
		if enc(t, f) > size {
			break
		}
		best = f
	}
	if best == nil {
		t.Fatalf("no data frame fits %d bytes", size)
	}
	return best
}

func enc(t *testing.T, f frame.Frame) int {
	t.Helper()
	b, err := frame.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// record is one built record, decoded.
type record []frame.Frame

func build(t *testing.T, m *Mux) (record, int) {
	t.Helper()
	items, size := m.buildRecordLocked()
	if size > m.recordPlaintext {
		t.Fatalf("record of %d bytes over the %d limit", size, m.recordPlaintext)
	}
	if len(items) > MaxFramesPerRecord {
		t.Fatalf("record of %d frames", len(items))
	}
	var r record
	for _, b := range items {
		f, err := frame.Unmarshal(b)
		if err != nil {
			t.Fatal(err)
		}
		r = append(r, f)
	}
	return r, size
}

// checker follows every data frame queued and sent per channel.
type checker struct {
	t      *testing.T
	queued map[uint32]uint32 // next seq to queue
	sent   map[uint32]uint32 // next seq expected out
}

func newChecker(t *testing.T) *checker {
	return &checker{t: t, queued: map[uint32]uint32{}, sent: map[uint32]uint32{}}
}

func (c *checker) queue(m *Mux, ch *channel, size int) {
	c.t.Helper()
	seq := c.queued[ch.id]
	c.queued[ch.id]++
	if err := m.enqueueChannelLocked(ch, seqData(c.t, ch.id, seq, size)); err != nil {
		c.t.Fatal(err)
	}
}

// out checks a record's data frames against per-channel FIFO and returns
// how many frames each channel had in it.
func (c *checker) out(r record) map[uint32]int {
	c.t.Helper()
	got := map[uint32]int{}
	for _, f := range r {
		d, ok := f.(*frame.Data)
		if !ok {
			continue
		}
		seq := binary.BigEndian.Uint32(d.Bytes)
		if want := c.sent[d.Ch]; seq != want {
			c.t.Fatalf("channel %d: frame %d out, want %d (lost, duplicated or reordered)", d.Ch, seq, want)
		}
		c.sent[d.Ch]++
		got[d.Ch]++
	}
	return got
}

// done checks that everything queued has left.
func (c *checker) done(m *Mux) {
	c.t.Helper()
	for id, n := range c.queued {
		if c.sent[id] != n {
			c.t.Fatalf("channel %d: %d of %d frames out", id, c.sent[id], n)
		}
	}
	if m.pendBytes != 0 || len(m.ctrl) != 0 || len(m.hot) != 0 || len(m.bulk) != 0 {
		c.t.Fatalf("queues not empty: %d bytes, %d ctrl, %d hot, %d bulk", m.pendBytes, len(m.ctrl), len(m.hot), len(m.bulk))
	}
}

// TestRecordFilledExactly: frames that fill a record to the byte all go
// in it, and the queues are left empty and unlisted.
func TestRecordFilledExactly(t *testing.T) {
	m := coalescer(testRecord)
	c := newChecker(t)
	hot := m.testChannel(1, mux.PriorityType)
	room := testRecord - arrayHeaderMax
	const frames = 4
	for i := range frames {
		size := room / frames
		if i == frames-1 {
			size = room - (frames-1)*(room/frames)
		}
		c.queue(m, hot, size)
	}
	r, size := build(t, m)
	if size != testRecord || len(r) != frames {
		t.Fatalf("record %d bytes, %d frames; want %d, %d", size, len(r), testRecord, frames)
	}
	c.out(r)
	c.done(m)
	if hot.listed || hot.outq != nil {
		t.Fatal("an emptied channel stayed listed")
	}
	// One byte over: the last frame starts the next record.
	c.queue(m, hot, room-20)
	c.queue(m, hot, 21)
	r, _ = build(t, m)
	if len(r) != 1 {
		t.Fatalf("over-full record took %d frames", len(r))
	}
	c.out(r)
	r, _ = build(t, m)
	c.out(r)
	c.done(m)
}

// TestUrgentFrameNotFitting: a control frame (here a channel's eof, which
// must stay behind that channel's data) that does not fit the record
// being built leads the next one; the flush is urgent until it has left.
func TestUrgentFrameNotFitting(t *testing.T) {
	m := coalescer(testRecord)
	c := newChecker(t)
	hot := m.testChannel(1, mux.PriorityType)
	ping := &frame.Ping{}
	// The ping and the data fill all but one byte of the record.
	c.queue(m, hot, testRecord-arrayHeaderMax-enc(t, ping)-1)
	if err := m.enqueueChannelLocked(hot, &frame.EOF{Ch: 1}); err != nil {
		t.Fatal(err)
	}
	if err := m.enqueueLocked(ping); err != nil {
		t.Fatal(err)
	}
	if !m.urgent {
		t.Fatal("eof and ping did not make the flush urgent")
	}
	// The ping (control queue) goes first and fits beside the data only
	// if room remains; the eof never overtakes the data.
	r1, _ := build(t, m)
	c.out(r1)
	r2, _ := build(t, m)
	c.out(r2)
	all := append(append(record{}, r1...), r2...)
	dataAt, eofAt, pings := -1, -1, 0
	for i, f := range all {
		switch f.(type) {
		case *frame.Data:
			dataAt = i
		case *frame.EOF:
			eofAt = i
		case *frame.Ping:
			pings++
		}
	}
	if eofAt < dataAt || pings != 1 {
		t.Fatalf("eof at %d before data at %d, or %d pings", eofAt, dataAt, pings)
	}
	if _, ok := r2[0].(*frame.EOF); len(r1) != 2 || !ok {
		t.Fatalf("records %v / %v: the eof that did not fit should lead the next record", r1, r2)
	}
	c.done(m)
}

// TestEmptiedAndRelistedChannels: channels emptied by a record leave the
// lists and rejoin at the back when they queue again, between builds;
// nothing is lost, duplicated or reordered, and every channel is drained.
func TestEmptiedAndRelistedChannels(t *testing.T) {
	m := coalescer(testRecord)
	c := newChecker(t)
	rng := rand.New(rand.NewPCG(1, 2))
	var chans []*channel
	for i := range 6 {
		typ := "file"
		if i%2 == 0 {
			typ = mux.PriorityType
		}
		chans = append(chans, m.testChannel(uint32(i+1), typ))
	}
	maxFrame := testRecord - arrayHeaderMax
	for round := range 500 {
		for range rng.IntN(4) {
			ch := chans[rng.IntN(len(chans))]
			c.queue(m, ch, 32+rng.IntN(maxFrame-32))
		}
		if rng.IntN(5) == 0 {
			m.enqueueLocked(&frame.Ping{})
		}
		r, _ := build(t, m)
		if len(r) == 0 && m.pendBytes > 0 {
			t.Fatalf("round %d: empty record with %d bytes queued", round, m.pendBytes)
		}
		c.out(r)
	}
	for m.pendBytes > 0 {
		r, _ := build(t, m)
		c.out(r)
	}
	c.done(m)
}

// TestBulkNotStarved: while the session channel refills a whole record's
// worth before every build, a bulk channel queuing full-size frames still
// gets one at least every other record, and each of several bulk channels
// within a bound set by their number; the session channel in turn waits
// at most one record (the one that gives a full-size bulk frame its turn).
func TestBulkNotStarved(t *testing.T) {
	for _, nbulk := range []int{1, 3} {
		t.Run(fmt.Sprint(nbulk, "bulk"), func(t *testing.T) {
			m := coalescer(testRecord)
			c := newChecker(t)
			hot := m.testChannel(1, mux.PriorityType)
			var bulk []*channel
			for i := range nbulk {
				b := m.testChannel(uint32(10+i), "file")
				bulk = append(bulk, b)
			}
			full := testRecord - arrayHeaderMax
			since := map[uint32]int{}
			hotSkipped := 0
			bound := 2 * nbulk
			for round := range 200 {
				for len(hot.outq) < 8 {
					c.queue(m, hot, 64) // keystroke-sized but endless: more than a record's worth
				}
				for _, b := range bulk {
					if len(b.outq) < 2 {
						c.queue(m, b, full)
					}
				}
				r, _ := build(t, m)
				got := c.out(r)
				for _, b := range bulk {
					if got[b.id] > 0 {
						since[b.id] = 0
						continue
					}
					since[b.id]++
					if since[b.id] > bound {
						t.Fatalf("round %d: bulk channel %d starved for %d records", round, b.id, since[b.id])
					}
				}
				if got[hot.id] == 0 {
					hotSkipped++
				} else {
					hotSkipped = 0
				}
				if hotSkipped > 1 {
					t.Fatalf("round %d: the session channel waited %d records", round, hotSkipped)
				}
			}
		})
	}
}
