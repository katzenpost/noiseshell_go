package nativemux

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

// ErrNotMultiplexed is returned by New for a Conn without native streams.
var ErrNotMultiplexed = errors.New("nativemux: transport has no native streams; use inbandmux")

// Mux is the native multiplexer over one Multiplexed transport.Conn and
// one Session.
type Mux struct {
	conn transport.Conn
	mx   transport.Multiplexed
	sess *noise.Session
	ctrl *recordWriter // control stream sender (sess.Send)

	mu            sync.Mutex
	channels      map[uint32]*channel
	incoming      chan *incoming
	closed        chan struct{}
	closeErr      error
	closeOnce     sync.Once
	loops         sync.WaitGroup
	pingWaiters   []chan struct{}
	globals       chan *mux.Request
	globalWaiters map[uint32]chan *frame.GlobalReply
	nextGlobal    uint32

	// trace is the test tap of SetTrace.
	trace atomic.Pointer[func(ch uint32, f frame.Frame)]

	// rekeyInterval is the per-stream time budget; tests shrink it with
	// setRekeyInterval. Guarded by mu.
	rekeyInterval time.Duration
}

// New wraps a connection whose handshake produced sess. The mux owns both
// and starts its control and accept goroutines. conn must implement
// transport.Multiplexed.
func New(conn transport.Conn, sess *noise.Session) (*Mux, error) {
	mx, ok := conn.(transport.Multiplexed)
	if !ok {
		return nil, ErrNotMultiplexed
	}
	m := &Mux{
		conn:          conn,
		mx:            mx,
		sess:          sess,
		channels:      map[uint32]*channel{},
		incoming:      make(chan *incoming, mux.IncomingQueue),
		globals:       make(chan *mux.Request, mux.RequestQueue),
		globalWaiters: map[uint32]chan *frame.GlobalReply{},
		closed:        make(chan struct{}),
		rekeyInterval: RekeyInterval,
	}
	m.ctrl = newRecordWriter(conn, sess.Send, m.rekeyInterval)
	m.loops.Add(2)
	go m.controlLoop()
	go m.acceptLoop()
	return m, nil
}

var _ mux.Mux = (*Mux)(nil)

func (m *Mux) isClosed() bool {
	select {
	case <-m.closed:
		return true
	default:
		return false
	}
}

// fail closes the mux with err (nil means an orderly Close).
func (m *Mux) fail(err error) {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		if err == nil {
			err = mux.ErrClosed
		}
		m.closeErr = err
		close(m.closed)
		chans := make([]*channel, 0, len(m.channels))
		for _, ch := range m.channels {
			chans = append(chans, ch)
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
		for _, ch := range chans {
			ch.step(chanfsm.Event{Kind: chanfsm.MuxClosed}, nil, nil)
		}
		m.conn.Close()
		go func() {
			m.loops.Wait()
			m.ctrl.reset()
			m.sess.Reset()
		}()
	})
}

// Close implements mux.Mux.
func (m *Mux) Close() error {
	m.fail(nil)
	return nil
}

// Flush implements mux.Mux. Every frame is written as soon as it is
// produced; the transport packetises, so there is nothing to flush.
func (m *Mux) Flush() error {
	if m.isClosed() {
		return m.closeErr
	}
	return nil
}

// Open implements mux.Mux.
func (m *Mux) Open(ctx context.Context, typ string, params frame.Params) (mux.Channel, error) {
	if m.isClosed() {
		return nil, m.closeErr
	}
	s, err := m.mx.OpenStream(ctx)
	if err != nil {
		if m.isClosed() {
			return nil, m.closeErr
		}
		return nil, err
	}
	ch, err := m.newChannel(s, typ)
	if err != nil {
		s.Close()
		return nil, err
	}
	if !m.register(ch) {
		s.Close()
		ch.w.reset()
		ch.r.cs.Reset()
		return nil, m.closeErr
	}
	ch.step(chanfsm.Event{Kind: chanfsm.LocalOpen}, &frame.Open{Ch: ch.id, Type: typ, Window: Window, Params: params}, nil)
	go ch.readLoop()
	select {
	case err := <-ch.opened:
		if err != nil {
			return nil, m.errOr(err)
		}
		return ch, nil
	case <-ctx.Done():
		// The peer still answers; an open_ok is met with close. If it
		// already came, the channel closes now.
		ch.step(chanfsm.Event{Kind: chanfsm.LocalCancelOpen}, nil, nil)
		return nil, ctx.Err()
	case <-m.closed:
		return nil, m.closeErr
	}
}

// errOr is the connection's error once the mux has failed (refused, say),
// else err: a stream operation that fails because the mux closed the
// transport must report why it closed, not the transport's own "closed".
func (m *Mux) errOr(err error) error {
	if m.isClosed() {
		return m.closeErr
	}
	return err
}

// register adds ch to the table unless the mux has closed.
func (m *Mux) register(ch *channel) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isClosed() {
		return false
	}
	m.channels[ch.id] = ch
	return true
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

// Ping sends a ping on the control stream and waits for a pong.
func (m *Mux) Ping(ctx context.Context) error {
	w := make(chan struct{})
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return m.closeErr
	}
	m.pingWaiters = append(m.pingWaiters, w)
	m.mu.Unlock()
	if err := m.ctrl.send(&frame.Ping{}); err != nil {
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

// controlLoop reads the control stream.
func (m *Mux) controlLoop() {
	defer m.loops.Done()
	rr := &recordReader{r: m.conn, cs: m.sess.Recv}
	for {
		frames, err := rr.next()
		if err != nil {
			if m.isClosed() {
				return
			}
			m.fail(fmt.Errorf("nativemux: control stream: %w", err))
			return
		}
		for _, f := range frames {
			if err := m.dispatchControl(f); err != nil {
				m.fail(err)
				return
			}
		}
	}
}

func (m *Mux) dispatchControl(f frame.Frame) error {
	switch f := f.(type) {
	case *frame.Ping:
		return m.ctrl.send(&frame.Pong{})
	case *frame.Pong:
		m.mu.Lock()
		for _, w := range m.pingWaiters {
			close(w)
		}
		m.pingWaiters = nil
		m.mu.Unlock()
	case *frame.Global:
		id := f.ID
		req := mux.NewRequest(f.Kind_, f.Params, func(ok bool, params frame.Params) error {
			return m.ctrl.send(&frame.GlobalReply{ID: id, OK: ok, Params: params})
		})
		select {
		case m.globals <- req:
		default:
			return m.ctrl.send(&frame.GlobalReply{ID: f.ID, OK: false})
		}
	case *frame.GlobalReply:
		m.mu.Lock()
		w, ok := m.globalWaiters[f.ID]
		delete(m.globalWaiters, f.ID)
		m.mu.Unlock()
		if !ok {
			return fmt.Errorf("%w: reply to unknown global request %d", mux.ErrProtocol, f.ID)
		}
		w <- f
	case *frame.Refused:
		return mux.ErrRefused
	default:
		return fmt.Errorf("%w: frame %T on the control stream", mux.ErrProtocol, f)
	}
	return nil
}

// acceptLoop takes the peer's new streams and reads their open frame.
func (m *Mux) acceptLoop() {
	defer m.loops.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-m.closed
		cancel()
	}()
	for {
		s, err := m.mx.AcceptStream(ctx)
		if err != nil {
			if m.isClosed() {
				return
			}
			m.fail(fmt.Errorf("nativemux: accept stream: %w", err))
			return
		}
		go m.handleNewStream(s)
	}
}

// handleNewStream reads the first record of a peer-opened stream, which
// must be a single open frame, and queues it for Accept.
func (m *Mux) handleNewStream(s transport.Stream) {
	ch, err := m.newChannel(s, "")
	if err != nil {
		s.Close()
		m.fail(err)
		return
	}
	frames, err := ch.r.next()
	if err != nil {
		// A stream the peer abandoned before its open is its business.
		s.Close()
		ch.w.reset()
		ch.r.cs.Reset()
		return
	}
	if len(frames) != 1 {
		s.Close()
		m.fail(fmt.Errorf("%w: first record on stream %d carries %d frames, want one open", mux.ErrProtocol, ch.id, len(frames)))
		return
	}
	op, ok := frames[0].(*frame.Open)
	if !ok || op.Ch != ch.id {
		s.Close()
		m.fail(fmt.Errorf("%w: first frame on stream %d is %T, want open for it", mux.ErrProtocol, ch.id, frames[0]))
		return
	}
	ch.typ = op.Type
	if !m.register(ch) {
		s.Close()
		ch.w.reset()
		ch.r.cs.Reset()
		return
	}
	ch.step(chanfsm.Event{Kind: chanfsm.OpenReceived}, nil, nil)
	go ch.readLoop()
	in := &incoming{m: m, ch: ch, params: op.Params}
	select {
	case m.incoming <- in:
	default:
		in.Reject(mux.OpenErrResource, "too many pending opens")
	}
}

func (m *Mux) newChannel(s transport.Stream, typ string) (*channel, error) {
	id, err := streamID(s)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	interval := m.rekeyInterval
	m.mu.Unlock()
	send, recv, err := streamCiphers(m.sess, s.ID())
	if err != nil {
		return nil, err
	}
	ch := &channel{
		m:       m,
		id:      id,
		typ:     typ,
		s:       s,
		w:       newRecordWriter(s, send, interval),
		r:       &recordReader{r: s, cs: recv},
		opened:  make(chan error, 1),
		reqs:    make(chan *mux.Request, mux.RequestQueue),
		waiters: map[uint32]chan *frame.Reply{},
	}
	ch.cond = sync.NewCond(&ch.mu)
	return ch, nil
}

func (m *Mux) dropChannel(ch *channel) {
	m.mu.Lock()
	if m.channels[ch.id] == ch {
		delete(m.channels, ch.id)
	}
	m.mu.Unlock()
}

// incoming is a peer's open awaiting Accept or Reject; the channel
// machine refuses a second decision.
type incoming struct {
	m      *Mux
	ch     *channel
	params frame.Params
}

func (in *incoming) Type() string         { return in.ch.typ }
func (in *incoming) Params() frame.Params { return in.params }

func (in *incoming) Accept() (mux.Channel, error) {
	if in.m.isClosed() {
		return nil, in.m.closeErr
	}
	if err := in.ch.send(chanfsm.Event{Kind: chanfsm.LocalAccept}, &frame.OpenOK{Ch: in.ch.id, PeerCh: in.ch.id, Window: Window}); err != nil {
		return nil, err
	}
	return in.ch, nil
}

func (in *incoming) Reject(code uint32, msg string) error {
	if in.m.isClosed() {
		return in.m.closeErr
	}
	return in.ch.send(chanfsm.Event{Kind: chanfsm.LocalReject}, &frame.OpenErr{Ch: in.ch.id, Code: code, Msg: msg})
}

// traceRecv passes a frame received on channel ch (nil: its stream ended)
// to the test tap, if one is set.
func (m *Mux) traceRecv(ch uint32, f frame.Frame) {
	if fn := m.trace.Load(); fn != nil {
		(*fn)(ch, f)
	}
}

// SetTrace sets a tap that sees every frame received on a channel stream,
// and nil when the stream ends; for tests of wire order.
func (m *Mux) SetTrace(fn func(ch uint32, f frame.Frame)) { m.trace.Store(&fn) }

// Global implements mux.Mux: the request travels on the control stream.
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
	m.mu.Unlock()
	if err := m.ctrl.send(&frame.Global{ID: id, Kind_: kind, Params: params}); err != nil {
		m.mu.Lock()
		delete(m.globalWaiters, id)
		m.mu.Unlock()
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
