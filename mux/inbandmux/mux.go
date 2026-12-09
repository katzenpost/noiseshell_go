package inbandmux

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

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
	mu             sync.Mutex
	pending        [][]byte // encoded frames awaiting a record
	pendBytes      int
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
	m.loops.Add(2)
	go m.sendLoop()
	go m.recvLoop()
	return m
}

var _ mux.Mux = (*Mux)(nil)

// enqueue encodes f onto the pending queue. Caller holds mu.
func (m *Mux) enqueueLocked(f frame.Frame) error {
	b, err := frame.Marshal(f)
	if err != nil {
		return err
	}
	m.pending = append(m.pending, b)
	m.pendBytes += len(b)
	select {
	case m.kick <- struct{}{}:
	default:
	}
	return nil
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
			ch.failLocked()
		}
		for _, w := range m.pingWaiters {
			close(w)
		}
		m.pingWaiters = nil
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
	ch.opened = make(chan error, 1)
	m.channels[ch.id] = ch
	err := m.enqueueLocked(&frame.Open{Ch: ch.id, Type: typ, Window: m.window, Params: params})
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case err := <-ch.opened:
		if err != nil {
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		m.mu.Lock()
		defer m.mu.Unlock()
		if ch.localClosed {
			return nil, ctx.Err()
		}
		ch.localClosed = true
		if ch.isOpen {
			// The open_ok arrived as the context ended: the channel is
			// open on both sides, so close it properly.
			err := m.enqueueLocked(&frame.Close{Ch: ch.peerID})
			ch.failLocked()
			if err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		}
		// The peer still answers; the channel stays registered, marked
		// closed, so the open_ok is met with close (dispatchLocked).
		ch.failLocked()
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
	ch := &channel{m: m, id: m.nextID, typ: typ, recvWindow: m.window, reqs: make(chan *mux.Request, mux.RequestQueue), waiters: map[uint32]chan *frame.Reply{}}
	ch.cond = sync.NewCond(&m.mu)
	return ch
}

// sendLoop is the coalescer (PLAN 3.3a): it waits for pending frames,
// then flushes a record after the collection delay but no sooner than
// one send interval after the previous record, or immediately when a
// record's worth is pending or Flush is called.
func (m *Mux) sendLoop() {
	defer m.loops.Done()
	var (
		lastFlush time.Time
		timer     *time.Timer
		timerC    <-chan time.Time
	)
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timer, timerC = nil, nil
		}
	}
	for {
		select {
		case <-m.closed:
			stopTimer()
			return
		case <-m.kick:
			m.mu.Lock()
			full := m.pendBytes+arrayHeaderMax >= m.recordPlaintext
			have := len(m.pending) > 0
			m.mu.Unlock()
			if full {
				stopTimer()
				if err := m.flushRecords(false); err != nil {
					m.fail(err)
					return
				}
				lastFlush = time.Now()
				// The partial rest stays pending; the kick that announced
				// it may already have been consumed, so the clock must
				// be armed for it here.
				m.mu.Lock()
				have = len(m.pending) > 0
				m.mu.Unlock()
			}
			if have && timer == nil {
				next := time.Now().Add(m.collectionDelay)
				if earliest := lastFlush.Add(m.interval); earliest.After(next) {
					next = earliest
				}
				timer = time.NewTimer(time.Until(next))
				timerC = timer.C
			}
		case <-timerC:
			timer, timerC = nil, nil
			if err := m.flushRecords(true); err != nil {
				m.fail(err)
				return
			}
			lastFlush = time.Now()
		case done := <-m.flushReq:
			stopTimer()
			err := m.flushRecords(true)
			lastFlush = time.Now()
			done <- err
			if err != nil {
				m.fail(err)
				return
			}
		}
	}
}

// flushRecords sends full records while enough is pending and, if all is
// set, a final partial record with the rest.
func (m *Mux) flushRecords(all bool) error {
	for {
		m.mu.Lock()
		var items [][]byte
		size := arrayHeaderMax
		for len(m.pending) > 0 && len(items) < MaxFramesPerRecord {
			it := m.pending[0]
			if size+len(it) > m.recordPlaintext {
				break
			}
			items = append(items, it)
			size += len(it)
			m.pending = m.pending[1:]
			m.pendBytes -= len(it)
		}
		if len(m.pending) == 0 {
			m.pending = nil
		}
		partial := len(m.pending) == 0 || len(items) == 0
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
		if partial && !all {
			// Put the frames back; they wait for the clock.
			m.mu.Lock()
			m.pending = append(items, m.pending...)
			for _, it := range items {
				m.pendBytes += len(it)
			}
			m.mu.Unlock()
			return nil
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
		if partial {
			return nil
		}
	}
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

// dispatchLocked applies one received frame. Caller holds mu.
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
			return m.enqueueLocked(&frame.OpenErr{Ch: f.Ch, Code: mux.OpenErrResource, Msg: "too many pending opens"})
		}
	case *frame.OpenOK:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		if ch.opened == nil || ch.isOpen {
			return fmt.Errorf("%w: open_ok for channel %d not being opened", mux.ErrProtocol, f.Ch)
		}
		ch.peerID, ch.sendWindow, ch.isOpen = f.PeerCh, f.Window, true
		if ch.localClosed {
			// Open was abandoned; tell the peer and wait for its close.
			return m.enqueueLocked(&frame.Close{Ch: ch.peerID})
		}
		ch.opened <- nil
	case *frame.OpenErr:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		if ch.opened == nil || ch.isOpen {
			return fmt.Errorf("%w: open_err for channel %d not being opened", mux.ErrProtocol, f.Ch)
		}
		delete(m.channels, f.Ch)
		if ch.localClosed {
			return nil
		}
		ch.opened <- &mux.OpenError{Code: f.Code, Msg: f.Msg}
	case *frame.Data:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		return ch.receiveLocked(&ch.rbuf, f.Bytes)
	case *frame.Stderr:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		return ch.receiveLocked(&ch.ebuf, f.Bytes)
	case *frame.Credit:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		if ch.localClosed {
			return nil
		}
		if uint64(ch.sendWindow)+uint64(f.N) > uint64(m.window) {
			return fmt.Errorf("%w: credit overflow on channel %d", mux.ErrProtocol, f.Ch)
		}
		ch.sendWindow += f.N
		ch.cond.Broadcast()
	case *frame.EOF:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		ch.peerEOF = true
		ch.cond.Broadcast()
	case *frame.EOR:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		ch.peerEOR = true
		ch.cond.Broadcast()
	case *frame.Close:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		ch.peerClosed = true
		if !ch.localClosed {
			ch.localClosed = true
			if err := m.enqueueLocked(&frame.Close{Ch: ch.peerID}); err != nil {
				return err
			}
		}
		ch.failLocked()
		delete(m.channels, ch.id)
	case *frame.Request:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		peerID, id := ch.peerID, f.ID
		if ch.localClosed || ch.failed {
			// Nothing follows our close on this channel (the peer drops
			// the channel on receiving it); the request dies with it.
			return nil
		}
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.isClosed() {
				return m.closeErr
			}
			if ch.localClosed {
				// Our close went first; the peer has dropped the
				// channel and would take a reply as a protocol error.
				return mux.ErrClosed
			}
			return m.enqueueLocked(&frame.Reply{Ch: peerID, ID: id, OK: ok, Params: params})
		})
		select {
		case ch.reqs <- req:
		default:
			return m.enqueueLocked(&frame.Reply{Ch: peerID, ID: id, OK: false})
		}
	case *frame.Reply:
		ch, err := m.channelLocked(f.Ch)
		if err != nil {
			return err
		}
		w, ok := ch.waiters[f.ID]
		if !ok && ch.localClosed {
			return nil // a late reply to a request we gave up on
		}
		if !ok {
			return fmt.Errorf("%w: reply to unknown request %d on channel %d", mux.ErrProtocol, f.ID, f.Ch)
		}
		delete(ch.waiters, f.ID)
		w <- f
	case *frame.Global:
		// No global requests are defined in phase 1.
		return m.enqueueLocked(&frame.GlobalReply{ID: f.ID, OK: false})
	case *frame.GlobalReply:
		// None are outstanding; ignore.
	case *frame.Rekey:
		m.rekeyRecv = true
	case *frame.Ping:
		return m.enqueueLocked(&frame.Pong{})
	case *frame.Pong:
		for _, w := range m.pingWaiters {
			close(w)
		}
		m.pingWaiters = nil
	case *frame.EchoAck:
		// Phase 5.
	default:
		return fmt.Errorf("%w: unexpected frame %T", mux.ErrProtocol, f)
	}
	return nil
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

func (in *incoming) Accept() (mux.Channel, error) {
	m := in.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if in.decided {
		return nil, errDecided
	}
	in.decided = true
	if m.isClosed() {
		return nil, m.closeErr
	}
	ch := m.newChannelLocked(in.typ)
	ch.peerID, ch.sendWindow, ch.isOpen = in.peerID, in.window, true
	m.channels[ch.id] = ch
	if err := m.enqueueLocked(&frame.OpenOK{Ch: in.peerID, PeerCh: ch.id, Window: m.window}); err != nil {
		return nil, err
	}
	return ch, nil
}

func (in *incoming) Reject(code uint32, msg string) error {
	m := in.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if in.decided {
		return errDecided
	}
	in.decided = true
	if m.isClosed() {
		return m.closeErr
	}
	return m.enqueueLocked(&frame.OpenErr{Ch: in.peerID, Code: code, Msg: msg})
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
	}
	return 0
}
