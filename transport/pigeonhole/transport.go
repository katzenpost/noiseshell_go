//go:build pigeonhole

package pigeonhole

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	logging "gopkg.in/op/go-logging.v1"

	"github.com/katzenpost/katzenpost/pigeonservice/common"
	"github.com/katzenpost/katzenpost/pigeonservice/discovery"
	ps "github.com/katzenpost/pigeonhole_protocols/go/pigeonservice"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors of the transport.
var (
	// ErrNoDaemon: the options name no kpclientd socket.
	ErrNoDaemon = errors.New("pigeonhole: no kpclientd socket configured (daemon)")
	// ErrNoStateDir: a listener's options name no state directory.
	ErrNoStateDir = errors.New("pigeonhole: no state directory configured (state_dir)")
	// ErrNoFD: this transport has no socket descriptor to hand over.
	ErrNoFD = errors.New("pigeonhole: listeners are not descriptors; use Listen")
	// ErrLabel: a listener label that is not one.
	ErrLabel = fmt.Errorf("pigeonhole: a listener label is 1 to %d of A-Z a-z 0-9 . _ -, not starting with . or -", MaxLabelLength)
	// ErrServiceID: a host address that does not name a service.
	ErrServiceID = fmt.Errorf("pigeonhole: a host address is pigeonhole: and the service id, %d hex digits (noiseshd pigeonhole id prints it)", 2*ServiceIDSize)
	// ErrNoDirectory: the mixnet's PKI lists no service directory, so no
	// service can be looked up (or advertised).
	ErrNoDirectory = errors.New("pigeonhole: the mixnet lists no service directory")
)

// validLabel checks a listener label: it becomes a directory name.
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

// Label is a listener's label: addr, or DefaultListenerName when it is
// empty. It names the listener's directory under the state directory.
func Label(addr string) (string, error) {
	l := strings.TrimPrefix(addr, AddrScheme)
	if l == "" {
		l = DefaultListenerName
	}
	if err := validLabel(l); err != nil {
		return "", fmt.Errorf("%w: %q", err, addr)
	}
	return l, nil
}

// ParseServiceID reads a host address, "pigeonhole:" and 64 hex digits
// (or the digits alone).
func ParseServiceID(addr string) (common.ServiceID, error) {
	var id common.ServiceID
	s := strings.TrimPrefix(addr, AddrScheme)
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ServiceIDSize {
		return id, fmt.Errorf("%w, not %q", ErrServiceID, addr)
	}
	copy(id[:], b)
	return id, nil
}

// FormatServiceID is a service id as a host's address.
func FormatServiceID(id common.ServiceID) string {
	return AddrScheme + hex.EncodeToString(id[:])
}

// ServiceDir is the directory under stateDir holding the service key and
// database of the listener labelled label.
func ServiceDir(stateDir, label string) string { return filepath.Join(stateDir, label) }

// ServiceID loads the service key of the listener labelled label under
// stateDir, generating it on first use, and returns the service's id. It
// needs no kpclientd.
func ServiceID(stateDir, label string) (common.ServiceID, error) {
	if stateDir == "" {
		return common.ServiceID{}, ErrNoStateDir
	}
	l, err := Label(label)
	if err != nil {
		return common.ServiceID{}, err
	}
	dir := ServiceDir(stateDir, l)
	if err := os.MkdirAll(dir, StateDirMode); err != nil {
		return common.ServiceID{}, err
	}
	key, err := ps.LoadServiceKey(dir)
	if err != nil {
		return common.ServiceID{}, err
	}
	return key.ID(), nil
}

// Transport dials and listens over one Pigeonhole: the thin client to
// kpclientd, connected on first use, or an in-memory network in tests.
type Transport struct {
	daemon   string
	stateDir string
	poll     time.Duration
	rtt      time.Duration
	log      *logging.Logger

	mu           sync.Mutex
	ph           common.Pigeonhole
	closeBackend func() error
}

var _ transport.Transport = (*Transport)(nil)

// New is the registered constructor: a Transport that dials opts.Daemon
// on first use. A listener keeps its service key and database under
// opts.StateDir; a client needs no state.
func New(opts transport.Options) (transport.Transport, error) {
	return Open(opts)
}

// Open is New with the concrete type.
func Open(opts transport.Options) (*Transport, error) {
	if opts.Daemon == "" {
		return nil, ErrNoDaemon
	}
	return &Transport{daemon: opts.Daemon, stateDir: opts.StateDir, poll: common.DefaultPollInterval, rtt: RTTHint, log: newLogger()}, nil
}

// NewWith builds a Transport over any Pigeonhole (tests use katzenpost's
// in-memory phtest.Network); poll 0 is common.DefaultPollInterval.
func NewWith(ph common.Pigeonhole, stateDir string, poll time.Duration) *Transport {
	if poll <= 0 {
		poll = common.DefaultPollInterval
	}
	return &Transport{ph: ph, stateDir: stateDir, poll: poll, rtt: RTTHint, log: newLogger()}
}

// backend returns the Pigeonhole, connecting to kpclientd the first time.
func (t *Transport) backend() (common.Pigeonhole, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ph != nil {
		return t.ph, nil
	}
	ph, closeFn, err := dialThin(t.daemon)
	if err != nil {
		return nil, err
	}
	t.ph, t.closeBackend = ph, closeFn
	return ph, nil
}

// Close releases the thin client, if one was connected.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closeBackend == nil {
		return nil
	}
	err := t.closeBackend()
	t.ph, t.closeBackend = nil, nil
	return err
}

// Dial implements transport.Dialer: addr is "pigeonhole:<service id>". It
// looks the service up in the mixnet's service directories, mints a
// voucher, routes it sealed to the service through one of its voucher
// routers and waits for the service to induct it (pigeonservice.Dial):
// several mixnet round trips, minutes. Each Dial is a new framework
// session.
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	id, err := ParseServiceID(addr)
	if err != nil {
		return nil, err
	}
	ph, err := t.backend()
	if err != nil {
		return nil, err
	}
	dir, err := discovery.NewAll(ph, nil, t.poll)
	if err != nil {
		return nil, noDirectory(err)
	}
	d, err := dir.Lookup(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("pigeonhole: looking up service %s: %w", FormatServiceID(id), err)
	}
	c, err := ps.Dial(ctx, ph, d, ClientDisplayName, t.poll)
	if err != nil {
		return nil, fmt.Errorf("pigeonhole: dialing service %s: %w", FormatServiceID(id), err)
	}
	return newConn(c, ph.MaxPlaintext(), t.rtt, FormatServiceID(id), context.Background(), nil), nil
}

// Listen implements transport.Transport: addr is the listener's label
// ("default" if empty), naming its directory under the state directory,
// which holds the service key (generated on first use) and the framework's
// database. The listener is a pigeonservice.Service: it links with every
// voucher router in the PKI, advertises its descriptor in every service
// directory, and Accept returns the session each client's voucher opens.
func (t *Transport) Listen(ctx context.Context, addr string) (transport.Listener, error) {
	if t.stateDir == "" {
		return nil, ErrNoStateDir
	}
	label, err := Label(addr)
	if err != nil {
		return nil, err
	}
	dir := ServiceDir(t.stateDir, label)
	if err := os.MkdirAll(dir, StateDirMode); err != nil {
		return nil, err
	}
	key, err := ps.LoadServiceKey(dir)
	if err != nil {
		return nil, err
	}
	ph, err := t.backend()
	if err != nil {
		return nil, err
	}
	cfg := ps.Config{Key: key, DataDir: dir, DisplayName: ServerDisplayName, PollInterval: t.poll, Log: t.log}
	if adv, err := discovery.NewAll(ph, key, t.poll); err == nil {
		cfg.Advertiser = adv
	} else {
		// Still a service, which a directory added later does not list
		// until noiseshd restarts.
		t.log.Warningf("%v: service %s is not advertised", noDirectory(err), FormatServiceID(key.ID()))
	}
	svc, err := ps.NewService(cfg, ph)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		t:        t,
		svc:      svc,
		addr:     FormatServiceID(svc.ID()),
		max:      ph.MaxPlaintext(),
		accepted: make(chan *Conn),
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	l.wg.Add(1)
	go l.run()
	return l, nil
}

// noDirectory is ErrNoDirectory for a failure to list the directories:
// discovery.NewAll only lists them from the PKI, and the thin client
// reports a capability the PKI lacks as an error of its own.
func noDirectory(err error) error {
	if errors.Is(err, discovery.ErrNoDirectory) {
		return ErrNoDirectory
	}
	return fmt.Errorf("%w (%v)", ErrNoDirectory, err)
}

// Bind implements transport.Transport: a pigeonhole listener has no socket
// to hand over, so it returns no file; a privilege-separated server calls
// Listen in the transport role instead.
func (t *Transport) Bind(context.Context, string) (*os.File, error) { return nil, nil }

// ListenFile implements transport.Transport by refusing: see Bind.
func (t *Transport) ListenFile(*os.File) (transport.Listener, error) { return nil, ErrNoFD }

// Listener is one pigeonhole service. The framework's Run serves it: each
// client's session becomes a Conn that Accept returns, and the session
// ends when the Conn closes.
type Listener struct {
	t        *Transport
	svc      *ps.Service
	addr     string
	max      int
	accepted chan *Conn
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	once     sync.Once
}

var _ transport.Listener = (*Listener)(nil)

var errListenerClosed = errors.New("pigeonhole: listener closed")

// ID is the service's id, which clients name in their address.
func (l *Listener) ID() common.ServiceID { return l.svc.ID() }

// Accept implements transport.Listener: the next client's connection.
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

// Addr implements transport.Listener: "pigeonhole:<service id>", the
// address clients dial. It is public: the service directories list it.
func (l *Listener) Addr() string { return l.addr }

// Close implements transport.Listener: open connections end without an
// end box, their sessions are forgotten (a Noise session cannot resume),
// and the service withdraws from the directories. The service key and
// its links with the routers stay for the next Listen.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		l.cancel()
		l.wg.Wait()
		err = l.svc.Close()
	})
	return err
}

func (l *Listener) run() {
	defer l.wg.Done()
	err := l.svc.Run(l.ctx, ps.HandlerFunc(l.onSession))
	if err != nil && l.ctx.Err() == nil {
		l.t.log.Errorf("service %s stopped: %v", l.addr, err)
	}
}

// onSession hands a session to Accept as a Conn and holds it until the
// Conn closes or the listener does. Sessions the framework restored from
// its database after a restart come here too: their Noise session is
// gone, so the handshake fails and the Conn closes.
func (l *Listener) onSession(ctx context.Context, s *ps.Session) {
	var id [remoteIDSize]byte
	_, _ = rand.Read(id[:])
	c := newConn(s, l.max, l.t.rtt, remotePrefix+hex.EncodeToString(id[:]), ctx, func() { _ = s.Close() })
	select {
	case l.accepted <- c:
	case <-ctx.Done():
		c.abort()
		return
	}
	select {
	case <-c.done:
	case <-ctx.Done():
		c.abort()
	}
}
