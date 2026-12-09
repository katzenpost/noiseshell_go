package nativemux

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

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

	mu          sync.Mutex
	channels    map[uint32]*channel
	incoming    chan *incoming
	closed      chan struct{}
	closeErr    error
	closeOnce   sync.Once
	loops       sync.WaitGroup
	pingWaiters []chan struct{}

	// rekeyInterval is the per-stream time budget; tests shrink it.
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
		m.mu.Unlock()
		for _, ch := range chans {
			ch.mu.Lock()
			ch.failLocked()
			ch.mu.Unlock()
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
	ch.opened = make(chan error, 1)
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		s.Close()
		return nil, m.closeErr
	}
	m.channels[ch.id] = ch
	m.mu.Unlock()
	if err := ch.w.send(&frame.Open{Ch: ch.id, Type: typ, Window: Window, Params: params}); err != nil {
		m.dropChannel(ch)
		s.Close()
		return nil, err
	}
	go ch.readLoop()
	select {
	case err := <-ch.opened:
		if err != nil {
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		// The peer still answers; the channel stays registered, marked
		// closed, so open_ok is met with close (readLoop).
		ch.mu.Lock()
		ch.localClosed = true
		ch.failLocked()
		ch.mu.Unlock()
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
		// No global requests are defined in v1.
		return m.ctrl.send(&frame.GlobalReply{ID: f.ID, OK: false})
	case *frame.GlobalReply:
		// None are outstanding; ignore.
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
	in := &incoming{m: m, ch: ch, params: op.Params}
	select {
	case m.incoming <- in:
	default:
		ch.w.send(&frame.OpenErr{Ch: ch.id, Code: mux.OpenErrResource, Msg: "too many pending opens"})
		s.Close()
	}
}

func (m *Mux) newChannel(s transport.Stream, typ string) (*channel, error) {
	id, err := streamID(s)
	if err != nil {
		return nil, err
	}
	send, recv, err := streamCiphers(m.sess, s.ID())
	if err != nil {
		return nil, err
	}
	ch := &channel{
		m:       m,
		id:      id,
		typ:     typ,
		s:       s,
		w:       newRecordWriter(s, send, m.rekeyInterval),
		r:       &recordReader{r: s, cs: recv},
		reqs:    make(chan *mux.Request, mux.RequestQueue),
		waiters: map[uint32]chan *frame.Reply{},
	}
	ch.cond = sync.NewCond(&ch.mu)
	return ch, nil
}

func (m *Mux) dropChannel(ch *channel) {
	m.mu.Lock()
	delete(m.channels, ch.id)
	m.mu.Unlock()
}

// incoming is a peer's open awaiting Accept or Reject.
type incoming struct {
	m       *Mux
	ch      *channel
	params  frame.Params
	mu      sync.Mutex
	decided bool
}

func (in *incoming) Type() string         { return in.ch.typ }
func (in *incoming) Params() frame.Params { return in.params }

var errDecided = errors.New("nativemux: open already accepted or rejected")

func (in *incoming) decide() error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.decided {
		return errDecided
	}
	in.decided = true
	return nil
}

func (in *incoming) Accept() (mux.Channel, error) {
	if err := in.decide(); err != nil {
		return nil, err
	}
	m, ch := in.m, in.ch
	m.mu.Lock()
	if m.isClosed() {
		m.mu.Unlock()
		return nil, m.closeErr
	}
	m.channels[ch.id] = ch
	m.mu.Unlock()
	ch.mu.Lock()
	ch.isOpen = true
	ch.mu.Unlock()
	if err := ch.w.send(&frame.OpenOK{Ch: ch.id, PeerCh: ch.id, Window: Window}); err != nil {
		m.dropChannel(ch)
		ch.s.Close()
		return nil, err
	}
	go ch.readLoop()
	return ch, nil
}

func (in *incoming) Reject(code uint32, msg string) error {
	if err := in.decide(); err != nil {
		return err
	}
	ch := in.ch
	if in.m.isClosed() {
		return in.m.closeErr
	}
	err := ch.w.send(&frame.OpenErr{Ch: ch.id, Code: code, Msg: msg})
	ch.s.Close()
	ch.w.reset()
	ch.r.cs.Reset()
	return err
}
