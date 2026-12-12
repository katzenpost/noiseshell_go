package quic

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors of the quic transport.
var (
	// ErrNoBinding is returned when the TLS exporter is unavailable; the
	// handshake must not proceed without the binding.
	ErrNoBinding = errors.New("quic: TLS exporter unavailable")
	// ErrNotUDP is a ListenFile descriptor that is not a UDP socket.
	ErrNotUDP = errors.New("quic: descriptor is not a UDP socket")
)

// Transport dials and listens over QUIC.
type Transport struct{}

var _ transport.Transport = (*Transport)(nil)

// New is the registered constructor; Options are unused.
func New(_ transport.Options) (transport.Transport, error) {
	// quic-go reports an undersized UDP buffer through the standard log
	// package, which on noisesh is the remote command's stderr. Operator
	// tuning advice does not belong there; an operator who wants the
	// line back sets the variable to false.
	if _, set := os.LookupEnv(envDisableBufferWarning); !set {
		if err := os.Setenv(envDisableBufferWarning, "true"); err != nil {
			return nil, err
		}
	}
	return &Transport{}, nil
}

func quicConfig() *quicgo.Config {
	return &quicgo.Config{
		KeepAlivePeriod:      KeepAlivePeriod,
		MaxIdleTimeout:       MaxIdleTimeout,
		HandshakeIdleTimeout: HandshakeIdleTimeout,
		MaxIncomingStreams:   MaxIncomingStreams,
	}
}

// Dial implements transport.Dialer. addr is "host:port".
func (t *Transport) Dial(ctx context.Context, addr string) (transport.Conn, error) {
	raddr, err := net.ResolveUDPAddr(networkUDP, addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP(networkUDP, &net.UDPAddr{IP: localIPFor(raddr)})
	if err != nil {
		return nil, err
	}
	qt := &quicgo.Transport{Conn: udp}
	tlsConf := &tls.Config{
		// The certificate is throwaway and unauthenticated by design;
		// the Noise handshake authenticates the peer. See the package doc.
		InsecureSkipVerify: true,
		NextProtos:         []string{ALPN},
	}
	qc, err := qt.Dial(ctx, raddr, tlsConf, quicConfig())
	if err != nil {
		closeTransport(qt)
		return nil, err
	}
	c, err := newConn(qc, qt, true)
	if err != nil {
		qc.CloseWithError(closeCodeNormal, err.Error())
		closeTransport(qt)
		return nil, err
	}
	return c, nil
}

// localIPFor picks the unspecified address of the peer's family so the
// socket can reach it.
func localIPFor(raddr *net.UDPAddr) net.IP {
	if raddr.IP.To4() != nil {
		return net.IPv4zero
	}
	return net.IPv6unspecified
}

// Listen implements transport.Transport. addr is "host:port"; port 0 picks
// a free one and Addr reports it.
func (t *Transport) Listen(ctx context.Context, addr string) (transport.Listener, error) {
	f, err := t.Bind(ctx, addr)
	if err != nil {
		return nil, err
	}
	return t.ListenFile(f)
}

// Bind implements transport.Transport: the bound UDP socket, not yet
// serving QUIC.
func (t *Transport) Bind(_ context.Context, addr string) (*os.File, error) {
	laddr, err := net.ResolveUDPAddr(networkUDP, addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP(networkUDP, laddr)
	if err != nil {
		return nil, err
	}
	defer udp.Close()
	return udp.File()
}

// ListenFile implements transport.Transport: QUIC over a bound UDP socket
// (from Bind, possibly in another process). f is closed; the listener owns
// a duplicate.
func (t *Transport) ListenFile(f *os.File) (transport.Listener, error) {
	defer f.Close()
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotUDP, err)
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("%w: %T", ErrNotUDP, pc)
	}
	cert, err := ephemeralCert()
	if err != nil {
		udp.Close()
		return nil, err
	}
	qt := &quicgo.Transport{Conn: udp}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{ALPN},
		MinVersion:   tls.VersionTLS13,
	}
	ql, err := qt.Listen(tlsConf, quicConfig())
	if err != nil {
		closeTransport(qt)
		return nil, err
	}
	return &listener{ql: ql, qt: qt}, nil
}

// ephemeralCert mints the per-start self-signed certificate.
func ephemeralCert() (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: CertSubject},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(CertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

type listener struct {
	ql *quicgo.Listener
	qt *quicgo.Transport
}

func (l *listener) Accept(ctx context.Context) (transport.Conn, error) {
	qc, err := l.ql.Accept(ctx)
	if err != nil {
		return nil, err
	}
	c, err := newConn(qc, nil, false)
	if err != nil {
		qc.CloseWithError(closeCodeNormal, err.Error())
		return nil, err
	}
	return c, nil
}

func (l *listener) Addr() string { return l.ql.Addr().String() }

func (l *listener) Close() error {
	err := l.ql.Close()
	closeTransport(l.qt)
	return err
}

// Conn is one QUIC connection as a transport.Conn plus transport.Multiplexed.
type Conn struct {
	qc *quicgo.Conn
	qt *quicgo.Transport // owned by a dialed conn; nil when accepted
	// paths are the transports of the paths migrated to, kept open until
	// Close: closing a transport abruptly ends the connections on it.
	paths   []*quicgo.Transport
	closed  bool // Close has run: Migrate keeps no new path
	pathsMu sync.Mutex
	local   string // the socket migrated to last, if any
	// afterSwitch, if set, runs in Migrate after the path switch (tests).
	afterSwitch func(*quicgo.Transport)
	client      bool
	binding     []byte

	ctrlOnce sync.Once
	ctrl     *stream
	ctrlErr  error
	mu       sync.Mutex
	deadline time.Time
}

var (
	_ transport.Conn        = (*Conn)(nil)
	_ transport.Multiplexed = (*Conn)(nil)
)

func newConn(qc *quicgo.Conn, qt *quicgo.Transport, client bool) (*Conn, error) {
	st := qc.ConnectionState().TLS
	b, err := exportBinding(&st)
	if err != nil {
		return nil, err
	}
	return &Conn{qc: qc, qt: qt, client: client, binding: b}, nil
}

// keyingExporter is the part of tls.ConnectionState the binding needs.
type keyingExporter interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

// exportBinding derives the channel binding. Every failure is ErrNoBinding
// with the reason: the Noise handshake must not run unbound.
func exportBinding(st keyingExporter) (b []byte, err error) {
	defer func() {
		// A tls.ConnectionState not produced by a completed handshake has
		// no exporter and panics.
		if r := recover(); r != nil {
			b, err = nil, fmt.Errorf("%w: exporter %q: no TLS exporter (%v)", ErrNoBinding, ExporterLabel, r)
		}
	}()
	b, err = st.ExportKeyingMaterial(ExporterLabel, nil, ExporterLength)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: exporter %q: %v", ErrNoBinding, ExporterLabel, err)
	case len(b) != ExporterLength:
		return nil, fmt.Errorf("%w: exporter %q gave %d bytes, want %d", ErrNoBinding, ExporterLabel, len(b), ExporterLength)
	case allZero(b):
		return nil, fmt.Errorf("%w: exporter %q output is all zero", ErrNoBinding, ExporterLabel)
	}
	return b, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// control returns the control stream, opening (client) or accepting
// (server) it on first use.
func (c *Conn) control() (*stream, error) {
	c.ctrlOnce.Do(func() {
		// A deadline set before the stream exists bounds opening it too.
		ctx := c.qc.Context()
		c.mu.Lock()
		d := c.deadline
		c.mu.Unlock()
		if !d.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, d)
			defer cancel()
		}
		var s *quicgo.Stream
		if c.client {
			s, c.ctrlErr = c.qc.OpenStreamSync(ctx)
		} else {
			s, c.ctrlErr = c.qc.AcceptStream(ctx)
		}
		if c.ctrlErr != nil {
			return
		}
		if s.StreamID() != ControlStreamID {
			c.ctrlErr = fmt.Errorf("quic: first stream has id %d, want %d", s.StreamID(), ControlStreamID)
			return
		}
		c.ctrl = &stream{s: s}
		if !d.IsZero() {
			c.ctrlErr = s.SetDeadline(d)
		}
	})
	return c.ctrl, c.ctrlErr
}

// Read implements transport.Conn on the control stream.
func (c *Conn) Read(p []byte) (int, error) {
	s, err := c.control()
	if err != nil {
		return 0, err
	}
	return s.Read(p)
}

// Write implements transport.Conn on the control stream.
func (c *Conn) Write(p []byte) (int, error) {
	s, err := c.control()
	if err != nil {
		return 0, err
	}
	return s.Write(p)
}

// SetDeadline implements transport.Conn on the control stream. A deadline
// set before the stream exists is applied when it is opened.
func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	s := c.ctrl
	c.mu.Unlock()
	if s != nil {
		return s.SetDeadline(t)
	}
	return nil
}

// Close ends the connection and, for a dialed connection, its UDP socket.
func (c *Conn) Close() error {
	err := c.qc.CloseWithError(closeCodeNormal, closeReason)
	if c.qt != nil {
		closeTransport(c.qt)
	}
	c.pathsMu.Lock()
	c.closed = true
	for _, t := range c.paths {
		closeTransport(t)
	}
	c.paths = nil
	c.pathsMu.Unlock()
	return err
}

// Caps implements transport.Conn.
func (c *Conn) Caps() transport.Caps { return transport.Caps{RTTHint: RTTHint} }

// Binding implements transport.Conn: the TLS exporter output.
func (c *Conn) Binding() []byte { return c.binding }

// RemoteAddr implements transport.Conn.
func (c *Conn) RemoteAddr() string { return c.qc.RemoteAddr().String() }

// OpenStream implements transport.Multiplexed.
func (c *Conn) OpenStream(ctx context.Context) (transport.Stream, error) {
	if _, err := c.control(); err != nil {
		return nil, err
	}
	s, err := c.qc.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &stream{s: s}, nil
}

// AcceptStream implements transport.Multiplexed.
func (c *Conn) AcceptStream(ctx context.Context) (transport.Stream, error) {
	if _, err := c.control(); err != nil {
		return nil, err
	}
	s, err := c.qc.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &stream{s: s}, nil
}

// stream adapts *quic.Stream to transport.Stream.
type stream struct {
	s *quicgo.Stream
}

var _ transport.Stream = (*stream)(nil)

func (s *stream) Read(p []byte) (int, error)  { return s.s.Read(p) }
func (s *stream) Write(p []byte) (int, error) { return s.s.Write(p) }

// Close ends both directions: FIN on the send side and STOP_SENDING on the
// receive side.
func (s *stream) Close() error {
	err := s.s.Close()
	s.s.CancelRead(closeCodeNormal)
	return err
}

// CloseWrite sends FIN; the peer's Read returns io.EOF after the data.
func (s *stream) CloseWrite() error { return s.s.Close() }

func (s *stream) ID() uint64 { return uint64(s.s.StreamID()) }

func (s *stream) SetDeadline(t time.Time) error { return s.s.SetDeadline(t) }

// ErrNotClient: only the dialing side migrates (RFC 9000 section 9).
var ErrNotClient = errors.New("quic: only a client migrates")

// Migrate moves a dialed connection onto a new UDP socket bound to laddr
// ("" binds the unspecified address of the peer's family on a fresh
// port): QUIC connection migration through quic-go's AddPath, Probe and
// Switch (phase 5c, research/04). The server validates the new path and
// the streams carry on; the old socket is kept until Close. A fresh
// socket also follows the host's current routes, which is how a client
// that changed networks gets onto the new one.
func (c *Conn) Migrate(ctx context.Context, laddr string) error {
	if !c.client {
		return ErrNotClient
	}
	c.pathsMu.Lock()
	closed := c.closed
	c.pathsMu.Unlock()
	if closed {
		return net.ErrClosed
	}
	var la *net.UDPAddr
	if laddr == "" {
		raddr, ok := c.qc.RemoteAddr().(*net.UDPAddr)
		if !ok {
			return fmt.Errorf("quic: remote address %v is not UDP", c.qc.RemoteAddr())
		}
		la = &net.UDPAddr{IP: localIPFor(raddr)}
	} else {
		var err error
		if la, err = net.ResolveUDPAddr(networkUDP, laddr); err != nil {
			return err
		}
	}
	udp, err := net.ListenUDP(networkUDP, la)
	if err != nil {
		return err
	}
	qt := &quicgo.Transport{Conn: udp}
	path, err := c.qc.AddPath(qt)
	if err != nil {
		closeTransport(qt)
		return err
	}
	if err := path.Probe(ctx); err != nil {
		path.Close()
		closeTransport(qt)
		return err
	}
	if err := path.Switch(); err != nil {
		path.Close()
		closeTransport(qt)
		return err
	}
	if c.afterSwitch != nil {
		c.afterSwitch(qt)
	}
	c.pathsMu.Lock()
	if c.closed {
		// Close ran during the switch and has walked the paths.
		c.pathsMu.Unlock()
		path.Close()
		closeTransport(qt)
		return net.ErrClosed
	}
	c.paths = append(c.paths, qt)
	c.local = udp.LocalAddr().String()
	c.pathsMu.Unlock()
	return nil
}

// LocalAddr is the address the connection currently sends from.
func (c *Conn) LocalAddr() string {
	c.pathsMu.Lock()
	defer c.pathsMu.Unlock()
	if c.local != "" {
		return c.local
	}
	return c.qc.LocalAddr().String()
}

// closeTransport closes a quic-go Transport and its UDP socket: a
// Transport built around a socket it did not create leaves that socket
// open on Close.
func closeTransport(qt *quicgo.Transport) {
	qt.Close()
	qt.Conn.Close()
}
