package inbandmux

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/katzenpost/noiseshell_go/chanfsm"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/transport"
)

// Mux is the in-band multiplexer over one transport.Conn and one Session.
type Mux struct {
	conn transport.Conn
	sess *noise.Session

	// mu guards everything below and the channels' state; the conds share it.
	mu sync.Mutex
	// The coalescer's queues (PLAN 3.3a; phase 5a). ctrl holds encoded
	// frames with no ordering relation to any channel's data and is
	// drained first; hot and bulk list the channels with queued frames,
	// those of mux.PriorityType before the rest, each rotated to the back
	// when a record fills before it is empty. pendBytes counts every
	// queued byte; urgent is set by a frame mux.FlushesNow says about and
	// makes the next record leave without waiting for the clock.
	ctrl           [][]byte
	hot, bulk      []*channel
	pendBytes      int
	urgent         bool
	bulkOwed       bool // the last record carried no bulk frame although some were queued
	channels       map[uint32]*channel
	nextID         uint32
	incoming       chan *incoming
	kick           chan struct{}
	flushReq       chan chan error
	closed         chan struct{}
	closeErr       error
	closeOnce      sync.Once
	loops          sync.WaitGroup // sendLoop and recvLoop; the session is wiped after both exit
	sentSinceRekey int
	lastRekey      time.Time
	rekeys         atomic.Int64 // send-side rekeys so far; tests read it
	rekeyRecv      bool         // a rekey frame was seen in the record being processed
	pingWaiters    []chan struct{}
	trace          atomic.Pointer[func(ch uint32, f frame.Frame)] // test tap, SetTrace
	recordTap      atomic.Pointer[func(items [][]byte)]           // test tap: each record built, before it is sent
	queuedTap      atomic.Pointer[func(pendBytes int)]            // test tap: the queued bytes after each enqueue, under mu
	clock          clock                                          // the send clock's time source
	globals        chan *mux.Request
	globalWaiters  map[uint32]chan *frame.GlobalReply
	nextGlobal     uint32

	// Policy, settable before use (tests shrink them).
	window          uint32
	collectionDelay time.Duration
	interval        time.Duration
	recordPlaintext int // largest batch plaintext per record
	rekeyInterval   time.Duration
	maxData         int // largest data/stderr payload per frame
}

// New wraps a connection whose handshake produced sess. The mux owns both
// and starts its send and receive goroutines.
func New(conn transport.Conn, sess *noise.Session) *Mux {
	m := &Mux{
		conn:            conn,
		sess:            sess,
		channels:        map[uint32]*channel{},
		incoming:        make(chan *incoming, mux.IncomingQueue),
		globals:         make(chan *mux.Request, mux.RequestQueue),
		globalWaiters:   map[uint32]chan *frame.GlobalReply{},
		kick:            make(chan struct{}, 1),
		flushReq:        make(chan chan error),
		closed:          make(chan struct{}),
		window:          mux.InitialWindow,
		collectionDelay: mux.CollectionDelay,
		interval:        mux.SendInterval(conn.Caps()),
		recordPlaintext: DefaultRecordPlaintext,
		maxData:         frame.MaxPayload,
		rekeyInterval:   RekeyInterval,
		lastRekey:       time.Now(),
		clock:           newClock(),
	}
	if hint := conn.Caps().RecordSizeHint; hint > 0 && hint < MaxRecordSize {
		if p := hint - noise.LengthPrefixSize - aeadOverhead; p > 0 && p < m.recordPlaintext {
			m.recordPlaintext = p
		}
	}
	// A full data frame must fit one record with room for the batch header.
	if room := m.recordPlaintext - arrayHeaderMax - (frame.MaxFrameSize - frame.MaxPayload); room < m.maxData {
		m.maxData = room
	}
	if m.maxData < 1 {
		m.maxData = 1
	}
	m.loops.Add(2)
	go m.sendLoop()
	go m.recvLoop()
	return m
}

var _ mux.Mux = (*Mux)(nil)

// enqueueLocked encodes f onto the control queue, which the coalescer
// drains ahead of every channel queue. It is for frames whose order
// against a channel's frames does not matter: credit, global,
// global_reply, ping, pong and the open_err for an open never offered to
// the application. A channel's own frames go through
// enqueueChannelLocked. Caller holds mu.
func (m *Mux) enqueueLocked(f frame.Frame) error {
	b, err := frame.Marshal(f)
	if err != nil {
		return err
	}
	m.ctrl = append(m.ctrl, b)
	m.queuedLocked(f.Kind(), len(b))
	return nil
}

// enqueueReplyLocked queues a control frame sent in answer to the peer
// (pong, open_err, global_reply). Past MaxQueuedControl the peer is
// asking faster than it reads, and the connection fails rather than
// queueing without bound. Caller holds mu.
func (m *Mux) enqueueReplyLocked(f frame.Frame) error {
	if len(m.ctrl) >= MaxQueuedControl {
		return fmt.Errorf("%w: peer left %d control replies unread", mux.ErrProtocol, len(m.ctrl))
	}
	return m.enqueueLocked(f)
}

// enqueueChannelLocked appends f to ch's queue, behind the channel's
// earlier frames (open, data, stderr, eof, eor, close, request and reply
// keep their order within a channel, so an exit_status request still
// follows the last output), and lists the channel for the coalescer.
// Caller holds mu.
func (m *Mux) enqueueChannelLocked(ch *channel, f frame.Frame) error {
	b, err := frame.Marshal(f)
	if err != nil {
		return err
	}
	ch.outq = append(ch.outq, b)
	if d, ok := f.(*frame.Data); ok {
		ch.queued += uint64(len(d.Bytes)) // an echo_ack queued next follows these
	}
	if !ch.listed {
		ch.listed = true
		if ch.typ == mux.PriorityType {
			m.hot = append(m.hot, ch)
		} else {
			m.bulk = append(m.bulk, ch)
		}
	}
	m.queuedLocked(f.Kind(), len(b))
	return nil
}

// queuedLocked accounts a queued frame and wakes the coalescer.
func (m *Mux) queuedLocked(k frame.Kind, n int) {
	m.pendBytes += n
	if tap := m.queuedTap.Load(); tap != nil {
		(*tap)(m.pendBytes)
	}
	if mux.FlushesNow(k) {
		m.urgent = true
	}
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *Mux) enqueue(f frame.Frame) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return m.closeErr
	}
	return m.enqueueLocked(f)
}

func (m *Mux) isClosed() bool {
	select {
	case <-m.closed:
		return true
	default:
		return false
	}
}

// fail closes the mux with err (nil means an orderly Close) and wakes
// everything waiting.
func (m *Mux) fail(err error) {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		if err == nil {
			err = mux.ErrClosed
		}
		m.closeErr = err
		close(m.closed)
		for _, ch := range m.channels {
			ch.stepLocked(chanfsm.Event{Kind: chanfsm.MuxClosed}, nil)
		}
		for _, w := range m.pingWaiters {
			close(w)
		}
		m.pingWaiters = nil
		for id, w := range m.globalWaiters {
			close(w)
			delete(m.globalWaiters, id)
		}
		close(m.globals)
		m.mu.Unlock()
		m.conn.Close()
		// The loops own the cipher states; wipe the session once they
		// have stopped touching it.
		go func() {
			m.loops.Wait()
			m.sess.Reset()
		}()
	})
}

// Close implements mux.Mux.
func (m *Mux) Close() error {
	m.fail(nil)
	return nil
}

// Flush implements mux.Mux: the coalescer sends what it holds now.
func (m *Mux) Flush() error {
	done := make(chan error, 1)
	select {
	case m.flushReq <- done:
	case <-m.closed:
		return m.closeErr
	}
	select {
	case err := <-done:
		return err
	case <-m.closed:
		return m.closeErr
	}
}

// Open implements mux.Mux.
func (m *Mux) Open(ctx context.Context, typ string, params frame.Params) (mux.Channel, error) {
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return nil, m.closeErr
	}
	ch := m.newChannelLocked(typ)
	m.channels[ch.id] = ch
	err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalOpen}, &frame.Open{Ch: ch.id, Type: typ, Window: m.window, Params: params})
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case err := <-ch.opened:
		if err != nil {
			if m.isClosed() {
				// failLocked's ErrClosed raced m.closed: report why.
				return nil, m.closeErr
			}
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		// The peer still answers; an open_ok is met with close. If it
		// already came, the channel closes now.
		m.mu.Lock()
		ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalCancelOpen}, nil)
		m.mu.Unlock()
		return nil, ctx.Err()
	case <-m.closed:
		return nil, m.closeErr
	}
}

// Accept implements mux.Mux.
func (m *Mux) Accept(ctx context.Context) (mux.Incoming, error) {
	select {
	case in := <-m.incoming:
		return in, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.closed:
		return nil, m.closeErr
	}
}

// Ping sends a ping and waits for the pong (or any later pong).
func (m *Mux) Ping(ctx context.Context) error {
	w := make(chan struct{})
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return m.closeErr
	}
	m.pingWaiters = append(m.pingWaiters, w)
	err := m.enqueueLocked(&frame.Ping{})
	m.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case <-w:
		if m.isClosed() {
			return m.closeErr
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Mux) newChannelLocked(typ string) *channel {
	m.nextID++
	ch := &channel{m: m, id: m.nextID, typ: typ, recvWindow: m.window, opened: make(chan error, 1), reqs: make(chan *mux.Request, mux.RequestQueue), waiters: map[uint32]chan *frame.Reply{}}
	ch.cond = sync.NewCond(&m.mu)
	return ch
}

// sendLoop is the coalescer (PLAN 3.3a): it waits for pending frames,
// then flushes a record after the collection delay but no sooner than
// one send interval after the previous record, or immediately when a
// record's worth is pending, a control frame was queued (mux.FlushesNow)
// or Flush is called.
func (m *Mux) sendLoop() {
	defer m.loops.Done()
	var (
		lastFlush time.Time
		timerC    <-chan time.Time
		stop      func() bool // stops the armed timer; nil when none
	)
	stopTimer := func() {
		if stop != nil {
			stop()
			stop, timerC = nil, nil
		}
	}
	for {
		select {
		case <-m.closed:
			stopTimer()
			return
		case <-m.kick:
			m.mu.Lock()
			urgent := m.urgent
			m.urgent = false
			full := m.pendBytes+arrayHeaderMax >= m.recordPlaintext
			m.mu.Unlock()
			if urgent || full {
				stopTimer()
				if err := m.flushRecords(urgent); err != nil {
					m.fail(err)
					return
				}
				lastFlush = m.clock.Now()
			}
			// Whatever is still pending (the remainder after full records,
			// or frames enqueued while flushing, whose kick coalesced into
			// this one) gets the timer; without this re-check a kick lost
			// while flushing left a partial record stranded until the next
			// enqueue. An urgent frame queued meanwhile left its kick in
			// the channel, so the next iteration flushes it.
			m.mu.Lock()
			have := m.pendBytes > 0
			m.mu.Unlock()
			if have && stop == nil {
				now := m.clock.Now()
				next := now.Add(m.collectionDelay)
				if earliest := lastFlush.Add(m.interval); earliest.After(next) {
					next = earliest
				}
				timerC, stop = m.clock.NewTimer(next.Sub(now))
			}
		case <-timerC:
			stop, timerC = nil, nil
			if err := m.flushRecords(true); err != nil {
				m.fail(err)
				return
			}
			lastFlush = m.clock.Now()
		case done := <-m.flushReq:
			stopTimer()
			err := m.flushRecords(true)
			lastFlush = m.clock.Now()
			done <- err
			if err != nil {
				m.fail(err)
				return
			}
		}
	}
}

// flushRecords sends records while a record's worth is queued and, if all
// is set, a final partial record with the rest; otherwise the remainder
// waits for the clock, not counted toward the rekey budget.
func (m *Mux) flushRecords(all bool) error {
	for {
		m.mu.Lock()
		if !all && m.pendBytes+arrayHeaderMax < m.recordPlaintext {
			m.mu.Unlock()
			return nil
		}
		items, size := m.buildRecordLocked()
		more := m.pendBytes > 0
		if !more {
			// Whatever made the flush urgent has left with this record.
			m.urgent = false
		}
		rekey := false
		if len(items) > 0 {
			m.sentSinceRekey += size
			if m.sentSinceRekey >= RekeyAfterBytes || time.Since(m.lastRekey) >= m.rekeyInterval {
				if b, err := frame.Marshal(&frame.Rekey{}); err == nil && size+len(b) <= m.recordPlaintext {
					items = append(items, b)
					rekey = true
					m.sentSinceRekey = 0
					m.lastRekey = time.Now()
				}
			}
		}
		m.mu.Unlock()
		if len(items) == 0 {
			return nil
		}
		if tap := m.recordTap.Load(); tap != nil {
			(*tap)(items)
		}
		ct, err := m.sess.Send.Encrypt(nil, nil, encodeBatch(items))
		if err != nil {
			return err
		}
		if err := noise.WriteRecord(m.conn, ct); err != nil {
			return err
		}
		if rekey {
			if err := m.sess.Send.Rekey(); err != nil {
				return err
			}
			m.rekeys.Add(1)
		}
		if !more {
			return nil
		}
	}
}

// buildRecordLocked takes the frames of one record off the queues: the
// control queue first, then the interactive channels, then the rest, so a
// credit, a keystroke and a chunk of file data leave together (PLAN 3.3a)
// with the keystroke never behind the chunk.
//
// Strict priority alone would starve the bulk channels while a session
// channel keeps a record's worth queued (a yes, a cat), so the bulk list
// is owed a frame after a record that carried none of its frames although
// it had some queued: the next record then leaves room (bytes and a
// frame slot) for the head bulk channel's first frame before the control
// and interactive frames take the rest, and they fill whatever bulk does
// not use afterwards. A bulk frame is therefore never more than one
// record late, the interactive frames still lead every record, and each
// channel's frames keep their order. Caller holds mu.
func (m *Mux) buildRecordLocked() (items [][]byte, size int) {
	size = arrayHeaderMax
	byteLimit, frameLimit := m.recordPlaintext, MaxFramesPerRecord
	owed := m.bulkOwed && len(m.bulk) > 0
	if owed {
		byteLimit -= len(m.bulk[0].outq[0])
		frameLimit--
	}
	// take moves the leading frames of q that fit within the limits into
	// the record and returns how many.
	take := func(q [][]byte) int {
		n := 0
		for n < len(q) && len(items) < frameLimit && size+len(q[n]) <= byteLimit {
			items = append(items, q[n])
			size += len(q[n])
			m.pendBytes -= len(q[n])
			n++
		}
		return n
	}
	takeCtrl := func() {
		m.ctrl = m.ctrl[take(m.ctrl):]
		if len(m.ctrl) == 0 {
			m.ctrl = nil
		}
	}
	takeCtrl()
	m.hot = drainChannels(m.hot, take)
	byteLimit, frameLimit = m.recordPlaintext, MaxFramesPerRecord
	before := len(items)
	m.bulk = drainChannels(m.bulk, take)
	tookBulk := len(items) > before
	if owed {
		// Top up with what the reservation held back.
		takeCtrl()
		m.hot = drainChannels(m.hot, take)
	}
	m.bulkOwed = len(m.bulk) > 0 && !tookBulk
	return items, size
}

// drainChannels fills the record from the listed channels in order. A
// channel emptied leaves the list; the first one the record has no room
// for goes to the back, for fairness among channels of one priority, and
// ends the pass.
func drainChannels(list []*channel, take func([][]byte) int) []*channel {
	for len(list) > 0 {
		ch := list[0]
		ch.outq = ch.outq[take(ch.outq):]
		if len(ch.outq) > 0 {
			return append(list[1:], ch)
		}
		ch.outq = nil
		ch.listed = false
		list = list[1:]
	}
	return nil
}

// recvLoop reads records, decrypts, splits and dispatches.
func (m *Mux) recvLoop() {
	defer m.loops.Done()
	for {
		ct, err := noise.ReadRecord(m.conn)
		if err != nil {
			if m.isClosed() {
				return
			}
			m.fail(fmt.Errorf("mux: read: %w", err))
			return
		}
		pt, err := m.sess.Recv.Decrypt(nil, nil, ct)
		if err != nil {
			m.fail(fmt.Errorf("%w: %v", mux.ErrProtocol, err))
			return
		}
		frames, err := decodeBatch(pt)
		if err != nil {
			m.fail(err)
			return
		}
		m.mu.Lock()
		if m.isClosed() {
			// fail ran while this record was decrypted: the channels
			// are torn down and must not receive anything more.
			m.mu.Unlock()
			return
		}
		for _, f := range frames {
			if err := m.dispatchLocked(f); err != nil {
				m.mu.Unlock()
				m.fail(err)
				return
			}
		}
		rekey := m.rekeyRecv
		m.rekeyRecv = false
		m.mu.Unlock()
		if rekey {
			if err := m.sess.Recv.Rekey(); err != nil {
				m.fail(err)
				return
			}
		}
	}
}

func (m *Mux) channelLocked(id uint32) (*channel, error) {
	ch, ok := m.channels[id]
	if !ok {
		return nil, fmt.Errorf("%w: frame for unknown channel %d", mux.ErrProtocol, id)
	}
	return ch, nil
}

// dispatchLocked applies one received frame. Caller holds mu. Channel
// frames step the channel's machine.
func (m *Mux) dispatchLocked(f frame.Frame) error {
	if fn := m.trace.Load(); fn != nil {
		(*fn)(frameChannel(f), f)
	}
	switch f := f.(type) {
	case *frame.Open:
		in := &incoming{m: m, peerID: f.Ch, typ: f.Type, window: f.Window, params: f.Params}
		select {
		case m.incoming <- in:
		default:
			return m.enqueueReplyLocked(&frame.OpenErr{Ch: f.Ch, Code: mux.OpenErrResource, Msg: "too many pending opens"})
		}
		return nil
	case *frame.Global:
		id := f.ID
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			return m.enqueue(&frame.GlobalReply{ID: id, OK: ok, Params: params})
		})
		select {
		case m.globals <- req:
		default:
			return m.enqueueReplyLocked(&frame.GlobalReply{ID: f.ID, OK: false})
		}
		return nil
	case *frame.GlobalReply:
		w, ok := m.globalWaiters[f.ID]
		if !ok {
			return fmt.Errorf("%w: reply to unknown global request %d", mux.ErrProtocol, f.ID)
		}
		delete(m.globalWaiters, f.ID)
		w <- f
		return nil
	case *frame.Rekey:
		m.rekeyRecv = true
		return nil
	case *frame.Ping:
		return m.enqueueReplyLocked(&frame.Pong{})
	case *frame.Pong:
		for _, w := range m.pingWaiters {
			close(w)
		}
		m.pingWaiters = nil
		return nil
	case *frame.EchoAck:
		// Placed in the data stream for ReadEchoAck (phase 5b); it has no
		// part in the channel's lifecycle.
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		if !ch.st.Readable() {
			return nil
		}
		ch.cond.Broadcast()
		if err := ch.marks.Arrived(f.Out, f.InputSeq); err != nil {
			return fmt.Errorf("%w (channel %d)", err, ch.id)
		}
		return nil
	case *frame.Refused:
		return mux.ErrRefused
	}
	ch, err := m.channelLocked(frameChannel(f))
	if err != nil {
		return err
	}
	switch f := f.(type) {
	case *frame.OpenOK:
		if ch.st.Phase == chanfsm.Opening {
			ch.peerID, ch.sendWindow, ch.peerWindow = f.PeerCh, f.Window, f.Window
		}
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.OpenOKReceived}, f)
	case *frame.OpenErr:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.OpenErrReceived, Err: &mux.OpenError{Code: f.Code, Msg: f.Msg}}, f)
	case *frame.Data:
		return ch.receiveLocked(f, f.Bytes)
	case *frame.Stderr:
		return ch.receiveLocked(f, f.Bytes)
	case *frame.Credit:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.CreditReceived}, f)
	case *frame.EOF:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.EOFReceived}, f)
	case *frame.EOR:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.EORReceived}, f)
	case *frame.Close:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.CloseReceived}, f)
	case *frame.Request:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.RequestReceived, ReqID: f.ID}, f)
	case *frame.Reply:
		return ch.stepLocked(chanfsm.Event{Kind: chanfsm.ReplyReceived, ReqID: f.ID}, f)
	}
	return fmt.Errorf("%w: unexpected frame %T", mux.ErrProtocol, f)
}

// incoming is a peer's open awaiting Accept or Reject.
type incoming struct {
	m       *Mux
	peerID  uint32
	typ     string
	window  uint32
	params  frame.Params
	decided bool
}

func (in *incoming) Type() string         { return in.typ }
func (in *incoming) Params() frame.Params { return in.params }

var errDecided = errors.New("mux: open already accepted or rejected")

// decideLocked makes the channel the decision applies to: offered, with
// the peer's id and window.
func (in *incoming) decideLocked() (*channel, error) {
	m := in.m
	if in.decided {
		return nil, errDecided
	}
	in.decided = true
	if m.isClosed() {
		return nil, m.closeErr
	}
	ch := m.newChannelLocked(in.typ)
	ch.peerID, ch.sendWindow, ch.peerWindow = in.peerID, in.window, in.window
	if err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.OpenReceived}, nil); err != nil {
		return nil, err
	}
	return ch, nil
}

func (in *incoming) Accept() (mux.Channel, error) {
	m := in.m
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, err := in.decideLocked()
	if err != nil {
		return nil, err
	}
	m.channels[ch.id] = ch
	if err := ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalAccept}, &frame.OpenOK{Ch: in.peerID, PeerCh: ch.id, Window: m.window}); err != nil {
		return nil, err
	}
	return ch, nil
}

func (in *incoming) Reject(code uint32, msg string) error {
	m := in.m
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, err := in.decideLocked()
	if err != nil {
		return err
	}
	return ch.stepLocked(chanfsm.Event{Kind: chanfsm.LocalReject}, &frame.OpenErr{Ch: in.peerID, Code: code, Msg: msg})
}

// SetTrace sets a tap that sees every frame received, with the channel id
// it names (0 for connection frames); for tests of wire order.
func (m *Mux) SetTrace(fn func(ch uint32, f frame.Frame)) { m.trace.Store(&fn) }

// frameChannel is the channel id a frame names, or 0.
func frameChannel(f frame.Frame) uint32 {
	switch f := f.(type) {
	case *frame.Open:
		return f.Ch
	case *frame.OpenOK:
		return f.Ch
	case *frame.OpenErr:
		return f.Ch
	case *frame.Data:
		return f.Ch
	case *frame.Stderr:
		return f.Ch
	case *frame.Credit:
		return f.Ch
	case *frame.EOF:
		return f.Ch
	case *frame.EOR:
		return f.Ch
	case *frame.Close:
		return f.Ch
	case *frame.Request:
		return f.Ch
	case *frame.Reply:
		return f.Ch
	case *frame.EchoAck:
		return f.Ch
	}
	return 0
}

// Global implements mux.Mux.
func (m *Mux) Global(ctx context.Context, kind string, params frame.Params) (bool, frame.Params, error) {
	w := make(chan *frame.GlobalReply, 1)
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return false, nil, m.closeErr
	}
	m.nextGlobal++
	id := m.nextGlobal
	m.globalWaiters[id] = w
	err := m.enqueueLocked(&frame.Global{ID: id, Kind_: kind, Params: params})
	m.mu.Unlock()
	if err != nil {
		return false, nil, err
	}
	select {
	case r, ok := <-w:
		if !ok {
			return false, nil, m.closeErr
		}
		return r.OK, r.Params, nil
	case <-ctx.Done():
		// The waiter stays registered (buffered) so the late reply is
		// taken and dropped rather than treated as unknown.
		return false, nil, ctx.Err()
	case <-m.closed:
		return false, nil, m.closeErr
	}
}

// Globals implements mux.Mux.
func (m *Mux) Globals() <-chan *mux.Request { return m.globals }
