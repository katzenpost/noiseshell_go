package pigeonhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/pigeonservice/common"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors of the transport.
var (
	// ErrNoDaemon: the options name no kpclientd socket.
	ErrNoDaemon = errors.New("pigeonhole: no kpclientd socket configured (daemon)")
	// ErrNoStateDir: the options name no state directory.
	ErrNoStateDir = errors.New("pigeonhole: no state directory configured (state_dir)")
	// ErrConnectBusy: every rendezvous index the dialer tried was taken.
	ErrConnectBusy = errors.New("pigeonhole: rendezvous stream busy; could not place a connect box")
	// ErrNoFD: this transport has no socket descriptor to hand over.
	ErrNoFD = errors.New("pigeonhole: listeners are not descriptors; use Listen")
	// ErrConnectBox: a malformed connect box in the rendezvous stream.
	ErrConnectBox = errors.New("pigeonhole: malformed connect box")
)

// Transport dials and listens over one mixnet backend and one state store.
type Transport struct {
	ph    common.Pigeonhole
	store StateStore
	poll  time.Duration
	rtt   time.Duration
	// closeBackend releases the backend (the thin client) when set.
	closeBackend func() error
}

var _ transport.Transport = (*Transport)(nil)

// NewWith builds a Transport over any backend and store (tests use an
// in-memory network); poll 0 is DefaultPollInterval.
func NewWith(ph common.Pigeonhole, store StateStore, poll time.Duration) *Transport {
	if poll <= 0 {
		poll = DefaultPollInterval
	}
	return &Transport{ph: ph, store: store, poll: poll, rtt: RTTHint}
}

// New is the registered constructor: a thin client to opts.Daemon and a
// FileStore in opts.StateDir.
func New(opts transport.Options) (transport.Transport, error) {
	if opts.Daemon == "" {
		return nil, ErrNoDaemon
	}
	if opts.StateDir == "" {
		return nil, ErrNoStateDir
	}
	if err := os.MkdirAll(opts.StateDir, StateDirMode); err != nil {
		return nil, err
	}
	ph, closeFn, err := dialThin(opts.Daemon)
	if err != nil {
		return nil, err
	}
	t := NewWith(ph, &FileStore{Dir: opts.StateDir}, 0)
	t.closeBackend = closeFn
	return t, nil
}

// Close releases the backend.
func (t *Transport) Close() error {
	if t.closeBackend != nil {
		return t.closeBackend()
	}
	return nil
}

// Dial implements transport.Dialer: addr is a listener's address. It
// creates the connection's two streams, appends a connect box to the
// rendezvous stream (verifying it landed, since a write over another
// dialer's box is a silent no-op), and returns once the box is stored. The
// listener learns of the connection when it next polls.
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	rwc, first, err := decodeAddr(addr)
	if err != nil {
		return nil, err
	}
	// The dialer's streams: D (it writes) and L (it reads).
	dwc, drc, dfirst, err := t.ph.NewStream()
	if err != nil {
		return nil, err
	}
	lwc, lrc, lfirst, err := t.ph.NewStream()
	if err != nil {
		return nil, err
	}
	box, err := encodeConnect(drc, dfirst, lwc, lfirst)
	if err != nil {
		return nil, err
	}
	if len(box) > t.ph.MaxPlaintext() {
		return nil, fmt.Errorf("pigeonhole: connect box of %d bytes exceeds a box of %d", len(box), t.ph.MaxPlaintext())
	}
	if err := t.placeConnect(ctx, addr, rwc, first, box); err != nil {
		return nil, err
	}
	id, err := newConnID()
	if err != nil {
		return nil, err
	}
	c := t.newConn(id, dwc, dfirst, lrc, lfirst, addr)
	if err := c.save(); err != nil {
		return nil, err
	}
	return c, nil
}

// placeConnect appends box to the rendezvous stream at the dialer's next
// index for this address, advancing past boxes other dialers wrote.
func (t *Transport) placeConnect(ctx context.Context, addr string, rwc *bacap.WriteCap, first *bacap.MessageBoxIndex, box []byte) error {
	key := keyDialerPrefix + hashKey(addr)
	idx := first
	if b, err := t.store.Load(key); err == nil {
		var ds dialerState
		if unmarshal(b, &ds) == nil {
			if saved, err := bacap.NewEmptyMessageBoxIndexFromBytes(ds.NextIdx); err == nil {
				idx = saved
			}
		}
	}
	rrc := rwc.ReadCap()
	for try := 0; try < MaxConnectRetries; try++ {
		next, err := common.WriteRetry(ctx, t.ph, rwc, idx, box)
		if err != nil {
			return err
		}
		// Verify: a box another dialer wrote first stays as it was.
		got, _, err := t.ph.Read(ctx, rrc, idx)
		if err != nil {
			return err
		}
		idxb, _ := next.MarshalBinary()
		b, _ := marshal(&dialerState{NextIdx: idxb})
		t.store.Save(key, b)
		if bytes.Equal(got, box) {
			return nil
		}
		idx = next
	}
	return ErrConnectBusy
}

// encodeConnect pads a connect box to the box size.
func encodeConnect(drc *bacap.ReadCap, dfirst *bacap.MessageBoxIndex, lwc *bacap.WriteCap, lfirst *bacap.MessageBoxIndex) ([]byte, error) {
	var cb connectBox
	var err error
	cb.Version = ConnectVersion
	if cb.DReadCap, err = drc.MarshalBinary(); err != nil {
		return nil, err
	}
	if cb.DFirst, err = dfirst.MarshalBinary(); err != nil {
		return nil, err
	}
	if cb.LWriteCap, err = lwc.MarshalBinary(); err != nil {
		return nil, err
	}
	if cb.LFirst, err = lfirst.MarshalBinary(); err != nil {
		return nil, err
	}
	return marshal(&cb)
}

// decodeConnect parses a connect box.
func decodeConnect(b []byte) (drc *bacap.ReadCap, dfirst *bacap.MessageBoxIndex, lwc *bacap.WriteCap, lfirst *bacap.MessageBoxIndex, err error) {
	var cb connectBox
	if err := unmarshal(b, &cb); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrConnectBox, err)
	}
	if cb.Version != ConnectVersion {
		return nil, nil, nil, nil, fmt.Errorf("%w: version %d", ErrConnectBox, cb.Version)
	}
	if drc, err = bacap.ReadCapFromBytes(cb.DReadCap); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrConnectBox, err)
	}
	if dfirst, err = bacap.NewEmptyMessageBoxIndexFromBytes(cb.DFirst); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrConnectBox, err)
	}
	if lwc, err = bacap.NewWriteCapFromBytes(cb.LWriteCap); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrConnectBox, err)
	}
	if lfirst, err = bacap.NewEmptyMessageBoxIndexFromBytes(cb.LFirst); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrConnectBox, err)
	}
	return drc, dfirst, lwc, lfirst, nil
}

// Listen implements transport.Transport: addr names the listener's state
// entry (any label, "default" if empty); the rendezvous stream is created
// on first use and reused after a restart, so Addr() is stable.
func (t *Transport) Listen(ctx context.Context, addr string) (transport.Listener, error) {
	if addr == "" {
		addr = DefaultListenerName
	}
	key := keyListenerPrefix + addr
	var wc *bacap.WriteCap
	var first, ridx *bacap.MessageBoxIndex
	if b, err := t.store.Load(key); err == nil {
		var ls listenerState
		if err := unmarshal(b, &ls); err != nil {
			return nil, err
		}
		if wc, err = bacap.NewWriteCapFromBytes(ls.WriteCap); err != nil {
			return nil, err
		}
		if first, err = bacap.NewEmptyMessageBoxIndexFromBytes(ls.First); err != nil {
			return nil, err
		}
		if ridx, err = bacap.NewEmptyMessageBoxIndexFromBytes(ls.ReadIdx); err != nil {
			return nil, err
		}
	} else if errors.Is(err, ErrNoState) {
		if wc, _, first, err = t.ph.NewStream(); err != nil {
			return nil, err
		}
		ridx = first
	} else {
		return nil, err
	}
	address, err := encodeAddr(wc, first)
	if err != nil {
		return nil, err
	}
	l := &Listener{t: t, key: key, addr: address, wc: wc, rc: wc.ReadCap(), first: first, readIdx: ridx}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	if err := l.save(); err != nil {
		return nil, err
	}
	return l, nil
}

// Bind implements transport.Transport: a pigeonhole listener has no socket
// to hand over, so it returns no file; a privilege-separated server calls
// Listen in the transport role instead.
func (t *Transport) Bind(context.Context, string) (*os.File, error) { return nil, nil }

// ListenFile implements transport.Transport by refusing: see Bind.
func (t *Transport) ListenFile(*os.File) (transport.Listener, error) { return nil, ErrNoFD }

// Resume rebuilds a connection from the state saved under id, continuing
// both streams where they stopped.
func (t *Transport) Resume(id string) (*Conn, error) {
	b, err := t.store.Load(keyConnPrefix + id)
	if err != nil {
		return nil, err
	}
	var st connState
	if err := unmarshal(b, &st); err != nil {
		return nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(st.WriteCap)
	if err != nil {
		return nil, err
	}
	widx, err := bacap.NewEmptyMessageBoxIndexFromBytes(st.WriteIdx)
	if err != nil {
		return nil, err
	}
	rc, err := bacap.ReadCapFromBytes(st.ReadCap)
	if err != nil {
		return nil, err
	}
	ridx, err := bacap.NewEmptyMessageBoxIndexFromBytes(st.ReadIdx)
	if err != nil {
		return nil, err
	}
	return t.newConn(id, wc, widx, rc, ridx, AddrScheme+"resumed"), nil
}

// Forget removes a connection's saved state.
func (t *Transport) Forget(id string) error { return t.store.Delete(keyConnPrefix + id) }

// Listener polls its rendezvous stream for connect boxes.
type Listener struct {
	t     *Transport
	key   string
	addr  string
	wc    *bacap.WriteCap
	rc    *bacap.ReadCap
	first *bacap.MessageBoxIndex

	mu      sync.Mutex
	readIdx *bacap.MessageBoxIndex
	ctx     context.Context
	cancel  context.CancelFunc
}

var _ transport.Listener = (*Listener)(nil)

// Accept implements transport.Listener: the next connect box becomes a
// connection whose state is saved; a malformed box is skipped.
func (l *Listener) Accept(ctx context.Context) (transport.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(l.ctx, cancel)
	defer stop()
	for {
		l.mu.Lock()
		idx := l.readIdx
		l.mu.Unlock()
		box, next, err := common.ReadWait(ctx, l.t.ph, l.rc, idx, l.t.poll)
		if err != nil && !errors.Is(err, common.ErrTombstone) {
			if l.ctx.Err() != nil {
				return nil, errListenerClosed
			}
			return nil, err
		}
		l.mu.Lock()
		l.readIdx = next
		l.mu.Unlock()
		if err := l.save(); err != nil {
			return nil, err
		}
		if err != nil {
			continue // tombstone
		}
		drc, dfirst, lwc, lfirst, err := decodeConnect(box)
		if err != nil {
			continue
		}
		id, err := newConnID()
		if err != nil {
			return nil, err
		}
		c := l.t.newConn(id, lwc, lfirst, drc, dfirst, AddrScheme+hashKey(string(box)))
		if err := c.save(); err != nil {
			return nil, err
		}
		return c, nil
	}
}

var errListenerClosed = errors.New("pigeonhole: listener closed")

func (l *Listener) save() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ls listenerState
	var err error
	if ls.WriteCap, err = l.wc.MarshalBinary(); err != nil {
		return err
	}
	if ls.First, err = l.first.MarshalBinary(); err != nil {
		return err
	}
	if ls.ReadIdx, err = l.readIdx.MarshalBinary(); err != nil {
		return err
	}
	b, err := marshal(&ls)
	if err != nil {
		return err
	}
	return l.t.store.Save(l.key, b)
}

// Addr implements transport.Listener: the address dialers use.
func (l *Listener) Addr() string { return l.addr }

// Close implements transport.Listener; the rendezvous stream and its
// position stay in the store.
func (l *Listener) Close() error {
	l.cancel()
	return nil
}

// newConnID is a random state key.
func newConnID() (string, error) {
	var b [connIDSize]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// hashKey turns an arbitrary string into a short key component.
func hashKey(s string) string {
	h := hashBytes([]byte(s))
	return hex.EncodeToString(h[:connIDSize])
}
