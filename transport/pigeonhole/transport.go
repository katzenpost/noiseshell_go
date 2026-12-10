//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors of the transport.
var (
	// ErrNoDaemon: the options name no kpclientd socket.
	ErrNoDaemon = errors.New("pigeonhole: no kpclientd socket configured (daemon)")
	// ErrNoStateDir: the options name no state directory.
	ErrNoStateDir = errors.New("pigeonhole: no state directory configured (state_dir)")
	// ErrNoFD: this transport has no socket descriptor to hand over.
	ErrNoFD = errors.New("pigeonhole: listeners are not descriptors; use Listen")
	// ErrLabel: a listener, voucher or link label that is not one.
	ErrLabel = fmt.Errorf("pigeonhole: a label is 1 to %d of A-Z a-z 0-9 . _ -, not starting with . or -", MaxLabelLength)
	// ErrNoVoucher: a first dial with no voucher to redeem.
	ErrNoVoucher = errors.New("pigeonhole: no link to this host yet and no voucher_file to redeem")
	// ErrVoucherExists: a voucher or link of that name already exists.
	ErrVoucherExists = errors.New("pigeonhole: a voucher or link of that name exists; revoke it first")
	// ErrUnknownVoucher: no voucher or link of that name.
	ErrUnknownVoucher = errors.New("pigeonhole: no voucher or link of that name")
	// ErrLinkBusy: another process has this link's connection open.
	ErrLinkBusy = errors.New("pigeonhole: another noisesh is using this link; one connection at a time per link")
)

// validLabel checks a label: it becomes a state file name.
func validLabel(s string) error {
	if s == "" || len(s) > MaxLabelLength || s[0] == '.' || s[0] == '-' {
		return ErrLabel
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return ErrLabel
		}
	}
	return nil
}

// label strips the scheme from an address and validates the rest.
func label(addr string) (string, error) {
	l := strings.TrimPrefix(addr, AddrScheme)
	if err := validLabel(l); err != nil {
		return "", fmt.Errorf("%w: %q", err, addr)
	}
	return l, nil
}

// Transport dials and listens over one mixnet backend and one state store.
type Transport struct {
	ph    Pigeonhole
	store StateStore
	poll  time.Duration
	rtt   time.Duration
	// voucherFile is read on a client's first dial of a link.
	voucherFile string
	// closeBackend releases the backend (the thin client) when set.
	closeBackend func() error
}

var _ transport.Transport = (*Transport)(nil)

// NewWith builds a Transport over any backend and store (tests use an
// in-memory network); poll 0 is DefaultPollInterval.
func NewWith(ph Pigeonhole, store StateStore, poll time.Duration) *Transport {
	if poll <= 0 {
		poll = DefaultPollInterval
	}
	return &Transport{ph: ph, store: store, poll: poll, rtt: RTTHint}
}

// New is the registered constructor: a thin client to opts.Daemon and a
// FileStore in opts.StateDir; opts.VoucherFile is the voucher a client
// redeems on its first dial.
func New(opts transport.Options) (transport.Transport, error) {
	return Open(opts)
}

// Open is New with the concrete type, for the voucher commands.
func Open(opts transport.Options) (*Transport, error) {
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
	t.voucherFile = opts.VoucherFile
	return t, nil
}

// SetVoucherFile names the voucher a client redeems on a first dial.
func (t *Transport) SetVoucherFile(path string) { t.voucherFile = path }

// Close releases the backend.
func (t *Transport) Close() error {
	if t.closeBackend != nil {
		return t.closeBackend()
	}
	return nil
}

// Dial implements transport.Dialer: addr ("pigeonhole:<label>" or the
// bare label) names the client's link to a server. The first dial of a
// label redeems the voucher in the voucher file, which takes a few mixnet
// round trips; later dials reuse the link. One connection at a time runs
// over a link: a second Dial while the first is open is ErrLinkBusy.
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	name, err := label(addr)
	if err != nil {
		return nil, err
	}
	k := key(keyLinkPrefix, name)
	unlock, err := t.store.Lock(k)
	if errors.Is(err, ErrLocked) {
		return nil, ErrLinkBusy
	}
	if err != nil {
		return nil, err
	}
	l, err := t.loadLink(k, AddrScheme+name)
	if errors.Is(err, ErrNoState) {
		l, err = t.redeem(ctx, k, AddrScheme+name)
	}
	if err != nil {
		unlock()
		return nil, err
	}
	l.client = true
	c, err := l.dial(unlock)
	if err != nil {
		unlock()
		return nil, err
	}
	return c, nil
}

// redeem inducts the voucher in the voucher file and saves the new link.
func (t *Transport) redeem(ctx context.Context, k, remote string) (*link, error) {
	if t.voucherFile == "" {
		return nil, ErrNoVoucher
	}
	path := t.voucherFile
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, rest)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pigeonhole: voucher_file: %w", err)
	}
	v, err := ParseVoucherCode(string(b))
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, t.voucherFile)
	}
	wc, first, peer, err := t.induct(ctx, v)
	if err != nil {
		return nil, err
	}
	l := t.newLink(k, remote, wc, first, peer, peer.GetMessageBoxIndex())
	if err := l.save(); err != nil {
		return nil, err
	}
	return l, nil
}

// Listen implements transport.Transport: addr is the listener's label
// ("default" if empty). The listener serves every voucher minted for that
// label and every link they became; vouchers minted while it runs are
// picked up within a poll interval.
func (t *Transport) Listen(ctx context.Context, addr string) (transport.Listener, error) {
	if addr == "" {
		addr = DefaultListenerName
	}
	name, err := label(addr)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		t:        t,
		name:     name,
		accepted: make(chan *Conn),
		pending:  map[string]context.CancelFunc{},
		links:    map[string]*serverLink{},
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	if err := l.scan(); err != nil {
		l.cancel()
		return nil, err
	}
	l.wg.Add(1)
	go l.supervise()
	return l, nil
}

// Bind implements transport.Transport: a pigeonhole listener has no socket
// to hand over, so it returns no file; a privilege-separated server calls
// Listen in the transport role instead.
func (t *Transport) Bind(context.Context, string) (*os.File, error) { return nil, nil }

// ListenFile implements transport.Transport by refusing: see Bind.
func (t *Transport) ListenFile(*os.File) (transport.Listener, error) { return nil, ErrNoFD }

// Listener serves one label's vouchers and links. Its goroutines: one
// supervisor that rescans the store every poll interval, one watcher per
// pending voucher waiting for its reply, and one watcher per link that has
// no connection open, waiting for the client's next one. Accept takes the
// connections the link watchers find.
type Listener struct {
	t        *Transport
	name     string
	accepted chan *Conn
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	mu      sync.Mutex
	pending map[string]context.CancelFunc // by voucher name
	links   map[string]*serverLink        // by voucher name
}

// serverLink is a link the listener holds, with the watcher that runs
// while it has no connection.
type serverLink struct {
	*link
	stop   context.CancelFunc
	active *Conn
}

var _ transport.Listener = (*Listener)(nil)

var errListenerClosed = errors.New("pigeonhole: listener closed")

// Accept implements transport.Listener: the next connection a client
// starts on any of the listener's links.
func (l *Listener) Accept(ctx context.Context) (transport.Conn, error) {
	select {
	case c := <-l.accepted:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, errListenerClosed
	}
}

// Addr implements transport.Listener: "pigeonhole:<label>". It is not a
// capability; clients reach the listener with vouchers.
func (l *Listener) Addr() string { return AddrScheme + l.name }

// Close implements transport.Listener: its goroutines stop; vouchers,
// links and their positions stay in the store.
func (l *Listener) Close() error {
	l.cancel()
	l.wg.Wait()
	return nil
}

// supervise rescans the store every poll interval.
func (l *Listener) supervise() {
	defer l.wg.Done()
	for sleepJitter(l.ctx, l.t.poll) == nil {
		_ = l.scan()
	}
}

// scan applies revocations, starts a watcher for each new pending voucher
// and each link not yet held, and stops the watchers of vouchers whose
// records are gone.
func (l *Listener) scan() error {
	st := l.t.store
	revoked, err := st.List(key(keyRevokedPrefix, l.name))
	if err != nil {
		return err
	}
	for _, name := range revoked {
		l.drop(name)
		_ = st.Delete(key(keyLinkPrefix, l.name, name))
		_ = st.Delete(key(keyRevokedPrefix, l.name, name))
	}
	vouchers, err := st.List(key(keyVoucherPrefix, l.name))
	if err != nil {
		return err
	}
	links, err := st.List(key(keyLinkPrefix, l.name))
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	present := map[string]bool{}
	for _, name := range vouchers {
		present[name] = true
		if _, ok := l.pending[name]; ok {
			continue
		}
		b, err := st.Load(key(keyVoucherPrefix, l.name, name))
		if err != nil {
			continue
		}
		p, err := pendingFrom(name, b)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithCancel(l.ctx)
		l.pending[name] = cancel
		l.wg.Add(1)
		go l.awaitVoucher(ctx, p)
	}
	for name, cancel := range l.pending {
		if !present[name] {
			cancel()
			delete(l.pending, name)
		}
	}
	for _, name := range links {
		if _, ok := l.links[name]; ok {
			continue
		}
		k := key(keyLinkPrefix, l.name, name)
		ln, err := l.t.loadLink(k, AddrScheme+name)
		if err != nil {
			continue
		}
		l.holdLocked(name, ln)
	}
	return nil
}

// awaitVoucher waits for a pending voucher's reply and turns it into a
// link.
func (l *Listener) awaitVoucher(ctx context.Context, p *pending) {
	defer l.wg.Done()
	wc, peer, err := l.t.awaitReply(ctx, p)
	if err != nil {
		// Cancelled (revoked, or the listener closed), or a reply that is
		// not one: the voucher stays listed until the operator revokes it.
		return
	}
	k := key(keyLinkPrefix, l.name, p.name)
	ln := l.t.newLink(k, AddrScheme+p.name, wc, wc.GetMessageBoxIndex(), peer, peer.GetMessageBoxIndex())
	// Held before its record exists, so a scan does not load it twice;
	// watched once the record is saved and the voucher's deleted.
	sl := &serverLink{link: ln}
	l.mu.Lock()
	if ctx.Err() != nil {
		l.mu.Unlock()
		return
	}
	l.links[p.name] = sl
	l.mu.Unlock()
	if err := ln.save(); err != nil {
		return
	}
	_ = l.t.store.Delete(key(keyVoucherPrefix, l.name, p.name))
	l.mu.Lock()
	if l.links[p.name] == sl && l.ctx.Err() == nil {
		l.watchLocked(sl)
	}
	l.mu.Unlock()
	// Single use: box 0 goes, so the voucher cannot be inducted again.
	vrc := p.vwc.ReadCap()
	_ = l.t.ph.Tombstone(l.ctx, p.vwc, vrc.GetMessageBoxIndex())
}

// holdLocked takes a link into the listener and starts its watcher.
func (l *Listener) holdLocked(name string, ln *link) {
	sl := &serverLink{link: ln}
	l.links[name] = sl
	l.watchLocked(sl)
}

// watchLocked starts the watcher of a link with no connection open.
func (l *Listener) watchLocked(sl *serverLink) {
	ctx, cancel := context.WithCancel(l.ctx)
	sl.stop = cancel
	l.wg.Add(1)
	go l.watch(ctx, sl)
}

// watch waits for the client's next connection on a link and hands it to
// Accept; the link is the connection's until it closes.
func (l *Listener) watch(ctx context.Context, sl *serverLink) {
	defer l.wg.Done()
	c, err := sl.nextConn(ctx)
	if err != nil {
		return
	}
	c.release = func() { l.release(sl, c) }
	l.mu.Lock()
	sl.active = c
	l.mu.Unlock()
	select {
	case l.accepted <- c:
	case <-ctx.Done():
		c.Close()
	}
}

// release takes a link back from a closed connection and watches it.
func (l *Listener) release(sl *serverLink, c *Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if sl.active != c || l.ctx.Err() != nil || l.links[l.nameOf(sl)] != sl {
		return
	}
	sl.active = nil
	l.watchLocked(sl)
}

func (l *Listener) nameOf(sl *serverLink) string {
	for name, s := range l.links {
		if s == sl {
			return name
		}
	}
	return ""
}

// drop forgets a revoked link: its watcher stops, its open connection
// closes, and nothing of it is saved again.
func (l *Listener) drop(name string) {
	l.mu.Lock()
	sl, ok := l.links[name]
	delete(l.links, name)
	var active *Conn
	if ok {
		active = sl.active
	}
	l.mu.Unlock()
	if !ok {
		return
	}
	sl.kill()
	if sl.stop != nil {
		sl.stop()
	}
	if active != nil {
		active.Close()
	}
}
