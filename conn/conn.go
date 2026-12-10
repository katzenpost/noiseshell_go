package conn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/mux/nativemux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

// Errors of Dial and Accept.
var (
	// ErrHostKeyUnknown: the server is not in known_hosts and the policy
	// forbids learning it.
	ErrHostKeyUnknown = errors.New("conn: host key unknown; record it with noisesh-keygen host add or connect with -o StrictHostKeyChecking=accept-new")
	// ErrHostKeyChanged: the server presented a key other than the pinned
	// one. It wraps noise.ErrPeerStatic.
	ErrHostKeyChanged = errors.New("conn: HOST KEY HAS CHANGED; the server is not the one recorded in known_hosts, or someone is in the middle")
	// ErrHostKeyRejected: the Confirmer said no.
	ErrHostKeyRejected = errors.New("conn: host key rejected")
	// ErrHello: the client's first encrypted payload was not a Hello.
	ErrHello = errors.New("conn: client sent no valid hello")
	// ErrKeyScheme: a pinned or configured key is for another scheme than
	// the protocol instance.
	ErrKeyScheme = errors.New("conn: key scheme does not match the protocol instance")
)

// DialOptions configures Dial.
type DialOptions struct {
	// Registry maps Host.Transport to a constructor (transport/all).
	Registry transport.Registry
	// Host is the resolved [[host]] entry: address, transport, proxy.
	Host config.Host
	// Protocol is the instance named by the host entry.
	Protocol protocol.Instance
	// Identity is the client's static key.
	Identity noise.StaticKey
	// User is the account to log in as (noise.Hello).
	User string
	// KnownHosts is the pinned key store; nil pins nothing and records
	// nothing (PolicyNone behaviour).
	KnownHosts KnownHosts
	// Policy is what to do with an unknown server key.
	Policy HostKeyPolicy
	// Confirm is consulted under PolicyAsk.
	Confirm Confirmer
	// Log receives debug lines; nil discards.
	Log *slog.Logger
}

// Client is an authenticated connection from the initiator's side.
type Client struct {
	Mux     mux.Mux
	Session *noise.Session
	Conn    transport.Conn
	// Caps is the transport's advisory characteristics.
	Caps transport.Caps
	// HostKey is the server's static public key, HostKeyNew whether this
	// connection recorded it for the first time.
	HostKey    []byte
	HostKeyNew bool
}

// Close ends the connection.
func (c *Client) Close() error { return c.Mux.Close() }

// HandshakeTimeout derives the handshake deadline from the transport.
func HandshakeTimeout(caps transport.Caps) time.Duration {
	d := caps.RTTHint * HandshakeRTTFactor
	if d < HandshakeTimeoutMin {
		return HandshakeTimeoutMin
	}
	return d
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

// Dial connects, handshakes and verifies the host key.
func Dial(ctx context.Context, opts DialOptions) (*Client, error) {
	log := logger(opts.Log)
	if err := opts.Protocol.Validate(); err != nil {
		return nil, err
	}
	scheme := opts.Protocol.Scheme()
	if opts.Identity == nil {
		return nil, errors.New("conn: no identity key")
	}
	name := opts.Host.Transport
	if name == "" {
		name = transport.DefaultName
	}
	ctor, err := opts.Registry.Lookup(name)
	if err != nil {
		return nil, err
	}
	tr, err := ctor(transport.Options{Proxy: opts.Host.Proxy, Daemon: opts.Host.Daemon, StateDir: opts.Host.StateDir, VoucherFile: opts.Host.VoucherFile})
	if err != nil {
		return nil, err
	}

	// Host key policy, before anything is sent.
	var pinned []byte
	var known *config.KnownHost
	if opts.KnownHosts != nil {
		if known, err = opts.KnownHosts.Lookup(opts.Host.Address); err != nil {
			return nil, err
		}
	}
	switch {
	case known != nil:
		if !equalFoldScheme(known.Scheme, scheme) {
			return nil, fmt.Errorf("%w: known_hosts has a %s key for %s, the protocol uses %s", ErrKeyScheme, known.Scheme, opts.Host.Address, scheme)
		}
		pinned = known.Key
	case opts.KnownHosts == nil || opts.Policy == PolicyNone:
	case opts.Policy == PolicyStrict || (opts.Policy == PolicyAsk && opts.Confirm == nil):
		return nil, fmt.Errorf("%w (%s, policy %s)", ErrHostKeyUnknown, opts.Host.Address, opts.Policy)
	}

	log.Debug("dialing", "transport", name, "address", opts.Host.Address)
	tconn, err := tr.Dial(ctx, opts.Host.Address)
	if err != nil {
		return nil, err
	}
	hs, err := noise.Initiator(opts.Protocol, opts.Identity, pinned, tconn.Binding())
	if err != nil {
		tconn.Close()
		return nil, err
	}
	// The host key decision is made the moment message 2 reveals the
	// server's static key, before message 3 would carry ours: a server we
	// do not trust never learns who tried to connect.
	hs.OnPeerStatic = func(rs []byte) error {
		if known != nil || opts.KnownHosts == nil || opts.Policy == PolicyNone || opts.Policy != PolicyAsk {
			return nil
		}
		fp := keyfile.Fingerprint(scheme, rs)
		ok, err := opts.Confirm(opts.Host.Address, scheme, fp)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s %s", ErrHostKeyRejected, opts.Host.Address, fp)
		}
		return nil
	}
	payloads, err := noise.HelloPayloads(&noise.Hello{User: opts.User})
	if err != nil {
		tconn.Close()
		return nil, err
	}
	caps := tconn.Caps()
	if err := tconn.SetDeadline(time.Now().Add(HandshakeTimeout(caps))); err != nil {
		tconn.Close()
		return nil, err
	}
	// Cancelling ctx aborts the handshake; the result is ctx's error,
	// not the protocol mismatch the closed connection would look like.
	stop := context.AfterFunc(ctx, func() { tconn.Close() })
	sess, _, err := noise.Run(hs, tconn, payloads)
	stop()
	if err != nil {
		tconn.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("conn: handshake with %s: %w", opts.Host.Address, cerr)
		}
		if errors.Is(err, noise.ErrPeerStatic) {
			return nil, fmt.Errorf("%w: %s (pinned %s): %w", ErrHostKeyChanged, opts.Host.Address, keyfile.Fingerprint(scheme, pinned), err)
		}
		return nil, err
	}
	if err := tconn.SetDeadline(time.Time{}); err != nil {
		tconn.Close()
		sess.Reset()
		return nil, err
	}
	fp := keyfile.Fingerprint(scheme, sess.PeerStatic)
	log.Debug("handshake complete", "host_key", fp, "protocol", opts.Protocol.Name)

	c := &Client{Session: sess, Conn: tconn, Caps: caps, HostKey: sess.PeerStatic}
	if known == nil && opts.KnownHosts != nil && opts.Policy != PolicyNone {
		// Under PolicyAsk the Confirmer already said yes (OnPeerStatic).
		if err := opts.KnownHosts.Add(config.KnownHost{Address: opts.Host.Address, Scheme: scheme, Key: sess.PeerStatic}); err != nil {
			tconn.Close()
			sess.Reset()
			return nil, err
		}
		c.HostKeyNew = true
		log.Info("recorded new host key", "address", opts.Host.Address, "fingerprint", fp)
	}
	if c.Mux, err = newMux(tconn, sess); err != nil {
		tconn.Close()
		sess.Reset()
		return nil, err
	}
	return c, nil
}

// newMux picks nativemux for a Multiplexed transport, inbandmux otherwise.
func newMux(tconn transport.Conn, sess *noise.Session) (mux.Mux, error) {
	if _, ok := tconn.(transport.Multiplexed); ok {
		return nativemux.New(tconn, sess)
	}
	return inbandmux.New(tconn, sess), nil
}

// AcceptOptions configures Accept.
type AcceptOptions struct {
	Protocol protocol.Instance
	// Static is the server's host key.
	Static noise.StaticKey
	// Authorizer decides whether the client may log in.
	Authorizer Authorizer
	// Log receives debug lines; nil discards.
	Log *slog.Logger
}

// Server is an authenticated connection from the responder's side.
type Server struct {
	Mux     mux.Mux
	Session *noise.Session
	Conn    transport.Conn
	Caps    transport.Caps
	// User is the authorized account, ClientKey the client's static key.
	User      string
	ClientKey []byte
}

// Close ends the connection.
func (s *Server) Close() error { return s.Mux.Close() }

// Pending is a connection whose handshake completed and whose hello was
// read: the client's identity and requested account are known, the
// decision is not yet made. Server or Refuse ends the state.
type Pending struct {
	Session *noise.Session
	Conn    transport.Conn
	Caps    transport.Caps
	// User is the requested account, ClientKey the client's static key,
	// Scheme its hpqc scheme (the protocol's).
	User      string
	ClientKey []byte
	Scheme    string
}

// Accept runs the responder handshake on an accepted transport connection,
// authorizes the client and returns the Server. On any failure the
// transport connection is closed; a client the Authorizer refuses is told
// so with a refused record first.
func Accept(ctx context.Context, tconn transport.Conn, opts AcceptOptions) (*Server, error) {
	log := logger(opts.Log)
	if opts.Authorizer == nil {
		tconn.Close()
		return nil, errors.New("conn: no authorizer")
	}
	p, err := AcceptHandshake(ctx, tconn, opts)
	if err != nil {
		return nil, err
	}
	fp := keyfile.Fingerprint(p.Scheme, p.ClientKey)
	if err := opts.Authorizer.Authorize(p.User, p.Scheme, p.ClientKey); err != nil {
		log.Warn("refused", "user", p.User, "key", fp, "remote", tconn.RemoteAddr(), "err", err)
		p.Refuse()
		return nil, err
	}
	log.Info("authenticated", "user", p.User, "key", fp, "remote", tconn.RemoteAddr())
	return p.Server()
}

// AcceptHandshake runs the responder handshake and reads the hello. On
// failure the transport connection is closed. The Authorizer is not
// consulted: the caller decides and calls Server or Refuse.
func AcceptHandshake(ctx context.Context, tconn transport.Conn, opts AcceptOptions) (*Pending, error) {
	if err := opts.Protocol.Validate(); err != nil {
		tconn.Close()
		return nil, err
	}
	hs, err := noise.Responder(opts.Protocol, opts.Static, tconn.Binding())
	if err != nil {
		tconn.Close()
		return nil, err
	}
	caps := tconn.Caps()
	if err := tconn.SetDeadline(time.Now().Add(HandshakeTimeout(caps))); err != nil {
		tconn.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { tconn.Close() })
	sess, payloads, err := noise.Run(hs, tconn, nil)
	stop()
	if err != nil {
		tconn.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("conn: handshake: %w", cerr)
		}
		return nil, err
	}
	fail := func(err error) (*Pending, error) {
		tconn.Close()
		sess.Reset()
		return nil, err
	}
	if err := tconn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	if len(payloads) <= noise.HelloMessageIndex {
		return fail(fmt.Errorf("%w: %d payloads", ErrHello, len(payloads)))
	}
	hello, err := noise.UnmarshalHello(payloads[noise.HelloMessageIndex])
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrHello, err))
	}
	return &Pending{Session: sess, Conn: tconn, Caps: caps, User: hello.User, ClientKey: sess.PeerStatic, Scheme: opts.Protocol.Scheme()}, nil
}

// Server builds the authenticated connection's multiplexer. On failure the
// transport connection is closed.
func (p *Pending) Server() (*Server, error) {
	return NewServer(p.Conn, p.Session, p.User, p.ClientKey)
}

// NewServer wraps an authenticated connection whose handshake produced sess
// in the multiplexer the transport calls for. The session process of a
// privilege-separated server calls it with the relayed connection.
func NewServer(tconn transport.Conn, sess *noise.Session, user string, clientKey []byte) (*Server, error) {
	s := &Server{Session: sess, Conn: tconn, Caps: tconn.Caps(), User: user, ClientKey: clientKey}
	m, err := newMux(tconn, sess)
	if err != nil {
		tconn.Close()
		sess.Reset()
		return nil, err
	}
	s.Mux = m
	return s, nil
}

// Refuse tells the client it is not authorized, with one refused record
// under the session's send key and no reason, then waits up to
// RefusedLinger for the client to hang up (so the record is not lost in a
// transport close racing it), closes the connection and wipes the keys.
func (p *Pending) Refuse() error {
	defer p.Session.Reset()
	defer p.Conn.Close()
	b, err := frame.Marshal(&frame.Refused{})
	if err != nil {
		return err
	}
	ct, err := p.Session.Send.Encrypt(nil, nil, frame.EncodeBatch([][]byte{b}))
	if err != nil {
		return err
	}
	if err := noise.WriteRecord(p.Conn, ct); err != nil {
		return err
	}
	if err := p.Conn.SetDeadline(time.Now().Add(RefusedLinger)); err != nil {
		return err
	}
	var buf [lingerReadSize]byte
	for {
		if _, err := p.Conn.Read(buf[:]); err != nil {
			return nil
		}
	}
}

func equalFoldScheme(a, b string) bool { return strings.EqualFold(a, b) }
