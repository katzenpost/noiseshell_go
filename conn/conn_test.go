package conn

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/mux/nativemux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

var xxInst = protocol.Instance{Name: "xx", Kind: protocol.KindNoise, NIKE: "x25519", Cipher: protocol.CipherChaChaPoly, Hash: protocol.HashBLAKE2b}

func newKey(t *testing.T) (noise.StaticKey, []byte) {
	t.Helper()
	k, err := keyfile.Generate(keyfile.KindNIKE, "x25519", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := agent.SoftKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b, b.Public()
}

// server listens on the given transport and serves Accept results.
type server struct {
	l       transport.Listener
	addr    string
	static  noise.StaticKey
	pub     []byte
	auth    Authorizer
	results chan result
}

type result struct {
	s   *Server
	err error
}

func startServer(t *testing.T, transportName, listen string, auth Authorizer) *server {
	t.Helper()
	ctor, err := all.Registry().Lookup(transportName)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ctor(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l, err := tr.Listen(context.Background(), listen)
	if err != nil {
		t.Fatal(err)
	}
	static, pub := newKey(t)
	s := &server{l: l, static: static, pub: pub, auth: auth, results: make(chan result, 16)}
	s.addr = l.Addr()
	if transportName == transport.NameTCP {
		s.addr = s.addr[len("tcp:"):]
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); l.Close() })
	go func() {
		for {
			c, err := l.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				srv, err := Accept(ctx, c, AcceptOptions{Protocol: xxInst, Static: static, Authorizer: auth})
				s.results <- result{srv, err}
			}()
		}
	}()
	return s
}

func (s *server) next(t *testing.T) result {
	t.Helper()
	select {
	case r := <-s.results:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no Accept result")
		return result{}
	}
}

// allowAll authorizes one key for one user.
type allowAll struct {
	user string
	key  []byte
}

func (a allowAll) Authorize(user, scheme string, key []byte) error {
	if user != a.user || string(key) != string(a.key) {
		return ErrNotAuthorized
	}
	return nil
}

func dialOpts(s *server, transportName string, id noise.StaticKey, kh KnownHosts, policy HostKeyPolicy) DialOptions {
	return DialOptions{
		Registry:   all.Registry(),
		Host:       config.Host{Address: s.addr, Transport: transportName},
		Protocol:   xxInst,
		Identity:   id,
		User:       "alice",
		KnownHosts: kh,
		Policy:     policy,
	}
}

// echo runs one accepted connection: every session channel is echoed.
func echo(srv *Server) {
	for {
		in, err := srv.Mux.Accept(context.Background())
		if err != nil {
			return
		}
		ch, err := in.Accept()
		if err != nil {
			return
		}
		go func() {
			io.Copy(ch, ch)
			ch.Close()
		}()
	}
}

func roundTrip(t *testing.T, c *Client) {
	t.Helper()
	ch, err := c.Mux.Open(context.Background(), "session", nil)
	if err != nil {
		t.Fatal(err)
	}
	ch.Write([]byte("hello"))
	ch.CloseWrite()
	got, err := io.ReadAll(ch)
	if err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	ch.Close()
}

func TestDialAcceptOverBothTransports(t *testing.T) {
	for _, tc := range []struct {
		name, listen string
		mux          any
	}{
		{transport.NameTCP, "tcp:127.0.0.1:0", (*inbandmux.Mux)(nil)},
		{transport.NameQUIC, "127.0.0.1:0", (*nativemux.Mux)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, pub := newKey(t)
			s := startServer(t, tc.name, tc.listen, allowAll{"alice", pub})
			kh := &MemoryKnownHosts{}
			c, err := Dial(context.Background(), dialOpts(s, tc.name, id, kh, PolicyAcceptNew))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			r := s.next(t)
			if r.err != nil {
				t.Fatal(r.err)
			}
			defer r.s.Close()
			go echo(r.s)
			if r.s.User != "alice" || string(r.s.ClientKey) != string(pub) {
				t.Fatalf("server saw %q %x", r.s.User, r.s.ClientKey)
			}
			if string(c.HostKey) != string(s.pub) || !c.HostKeyNew {
				t.Fatalf("host key %x new %v", c.HostKey, c.HostKeyNew)
			}
			if e := kh.KnownHostsFileData.Lookup(s.addr); e == nil || string(e.Key) != string(s.pub) || e.Scheme != "x25519" {
				t.Fatalf("not recorded: %+v", e)
			}
			switch tc.mux.(type) {
			case *inbandmux.Mux:
				if _, ok := c.Mux.(*inbandmux.Mux); !ok {
					t.Fatalf("mux %T", c.Mux)
				}
			case *nativemux.Mux:
				if _, ok := c.Mux.(*nativemux.Mux); !ok {
					t.Fatalf("mux %T", c.Mux)
				}
			}
			roundTrip(t, c)
			// Second dial: pinned, not new.
			c2, err := Dial(context.Background(), dialOpts(s, tc.name, id, kh, PolicyStrict))
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()
			if c2.HostKeyNew {
				t.Fatal("pinned key reported as new")
			}
			r2 := s.next(t)
			if r2.err != nil {
				t.Fatal(r2.err)
			}
			go echo(r2.s)
			roundTrip(t, c2)
		})
	}
}

func TestHostKeyPolicies(t *testing.T) {
	id, pub := newKey(t)
	s := startServer(t, transport.NameTCP, "tcp:127.0.0.1:0", allowAll{"alice", pub})
	// Strict with an unknown host fails before dialing.
	if _, err := Dial(context.Background(), dialOpts(s, transport.NameTCP, id, &MemoryKnownHosts{}, PolicyStrict)); !errors.Is(err, ErrHostKeyUnknown) {
		t.Fatalf("strict: %v", err)
	}
	// Ask without a confirmer is strict.
	if _, err := Dial(context.Background(), dialOpts(s, transport.NameTCP, id, &MemoryKnownHosts{}, PolicyAsk)); !errors.Is(err, ErrHostKeyUnknown) {
		t.Fatalf("ask/nil: %v", err)
	}
	// Ask, refused.
	o := dialOpts(s, transport.NameTCP, id, &MemoryKnownHosts{}, PolicyAsk)
	var asked string
	o.Confirm = func(address, scheme, fp string) (bool, error) { asked = fp; return false, nil }
	if _, err := Dial(context.Background(), o); !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("ask/no: %v", err)
	}
	if asked != keyfile.Fingerprint("x25519", s.pub) {
		t.Fatalf("confirmer saw %q", asked)
	}
	s.next(t) // the server side of the refused connection
	// Ask, accepted and recorded.
	kh := &MemoryKnownHosts{}
	o = dialOpts(s, transport.NameTCP, id, kh, PolicyAsk)
	o.Confirm = func(string, string, string) (bool, error) { return true, nil }
	c, err := Dial(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.next(t)
	if kh.KnownHostsFileData.Lookup(s.addr) == nil {
		t.Fatal("ask/yes did not record")
	}
	// No: connects, records nothing.
	kh = &MemoryKnownHosts{}
	c, err = Dial(context.Background(), dialOpts(s, transport.NameTCP, id, kh, PolicyNone))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.next(t)
	if len(kh.Hosts) != 0 {
		t.Fatal("policy no recorded a key")
	}
	// A changed key is refused under every policy.
	_, otherPub := newKey(t)
	for _, p := range []HostKeyPolicy{PolicyAsk, PolicyAcceptNew, PolicyStrict, PolicyNone} {
		kh := &MemoryKnownHosts{}
		kh.Add(config.KnownHost{Address: s.addr, Scheme: "x25519", Key: otherPub})
		o := dialOpts(s, transport.NameTCP, id, kh, p)
		o.Confirm = func(string, string, string) (bool, error) { return true, nil }
		if _, err := Dial(context.Background(), o); !errors.Is(err, ErrHostKeyChanged) || !errors.Is(err, noise.ErrPeerStatic) {
			t.Fatalf("policy %s with changed key: %v", p, err)
		}
		s.next(t)
	}
	// A pinned key of another scheme is refused before dialing.
	kh = &MemoryKnownHosts{}
	kh.Add(config.KnownHost{Address: s.addr, Scheme: "MLKEM768-X25519", Key: otherPub})
	if _, err := Dial(context.Background(), dialOpts(s, transport.NameTCP, id, kh, PolicyAcceptNew)); !errors.Is(err, ErrKeyScheme) {
		t.Fatalf("scheme mismatch: %v", err)
	}
}

func TestUnauthorizedClient(t *testing.T) {
	id, _ := newKey(t)
	_, otherPub := newKey(t)
	s := startServer(t, transport.NameQUIC, "127.0.0.1:0", allowAll{"alice", otherPub})
	c, err := Dial(context.Background(), dialOpts(s, transport.NameQUIC, id, nil, PolicyNone))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := s.next(t)
	if !errors.Is(r.err, ErrNotAuthorized) {
		t.Fatalf("server: %v", r.err)
	}
	// The server hung up after the handshake: the client's first open fails.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Mux.Open(ctx, "session", nil); err == nil {
		t.Fatal("open succeeded on a refused connection")
	}
	// Wrong user, right key.
	o := dialOpts(s, transport.NameQUIC, id, nil, PolicyNone)
	o.User = "bob"
	s.auth = allowAll{"alice", id.Public()}
	c2, err := Dial(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if r := s.next(t); !errors.Is(r.err, ErrNotAuthorized) {
		t.Fatalf("wrong user: %v", r.err)
	}
}

func TestFileStores(t *testing.T) {
	dir := t.TempDir()
	kh := &FileKnownHosts{Path: filepath.Join(dir, config.KnownHostsFile)}
	if e, err := kh.Lookup("h:1"); err != nil || e != nil {
		t.Fatalf("%v %v", e, err)
	}
	if err := kh.Add(config.KnownHost{Address: "h:1", Scheme: "x25519", Key: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if e, err := kh.Lookup("h:1"); err != nil || e == nil || e.Key[0] != 1 {
		t.Fatalf("%v %v", e, err)
	}
	au := &FileAuthorizer{User: "alice", Path: filepath.Join(dir, config.AuthorizedFile)}
	if err := au.Authorize("alice", "x25519", []byte{2}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("empty file: %v", err)
	}
	config.SaveAuthorized(au.Path, &config.AuthorizedFileData{Keys: []config.AuthorizedKey{{Scheme: "x25519", Key: []byte{2}}}})
	if err := au.Authorize("alice", "x25519", []byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := au.Authorize("bob", "x25519", []byte{2}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("other user: %v", err)
	}
}

func TestParsePolicyAndTimeout(t *testing.T) {
	for s, want := range map[string]HostKeyPolicy{"ask": PolicyAsk, "Accept-New": PolicyAcceptNew, "YES": PolicyStrict, "no": PolicyNone} {
		if p, err := ParsePolicy(s); err != nil || p != want {
			t.Errorf("%q: %v %v", s, p, err)
		}
	}
	if _, err := ParsePolicy("maybe"); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	if HandshakeTimeout(transport.Caps{RTTHint: time.Millisecond}) != HandshakeTimeoutMin {
		t.Fatal("fast transport timeout")
	}
	if HandshakeTimeout(transport.Caps{RTTHint: 30 * time.Second}) != 30*time.Minute {
		t.Fatal("slow transport timeout")
	}
	_ = mux.ErrClosed
}

// silentListener accepts transport connections and never speaks Noise.
func silentListener(t *testing.T, transportName, listen string) string {
	t.Helper()
	ctor, err := all.Registry().Lookup(transportName)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ctor(transport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l, err := tr.Listen(context.Background(), listen)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); l.Close() })
	go func() {
		for {
			c, err := l.Accept(ctx)
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	addr := l.Addr()
	if transportName == transport.NameTCP {
		addr = addr[len("tcp:"):]
	}
	return addr
}

// TestCancelledHandshakeIsNotMismatch: cancelling the context during a
// handshake with a silent peer ends Dial and Accept promptly with the
// context's error, not a protocol mismatch.
func TestCancelledHandshakeIsNotMismatch(t *testing.T) {
	for _, c := range []struct{ name, listen string }{{transport.NameTCP, "tcp:127.0.0.1:0"}, {transport.NameQUIC, "127.0.0.1:0"}} {
		t.Run(c.name, func(t *testing.T) {
			addr := silentListener(t, c.name, c.listen)
			id, _ := newKey(t)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := Dial(ctx, DialOptions{Registry: all.Registry(), Host: config.Host{Address: addr, Transport: c.name}, Protocol: xxInst, Identity: id, User: "alice"})
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, noise.ErrProtocolMismatch) || time.Since(start) > 5*time.Second {
				t.Fatalf("dial: %v after %v", err, time.Since(start))
			}

			// Accept against a client that connects and says nothing.
			ctor, _ := all.Registry().Lookup(c.name)
			tr, _ := ctor(transport.Options{})
			l, err := tr.Listen(context.Background(), c.listen)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			laddr := l.Addr()
			if c.name == transport.NameTCP {
				laddr = laddr[len("tcp:"):]
			}
			go func() {
				if cc, err := tr.Dial(context.Background(), laddr); err == nil {
					cc.Write([]byte{0})
					t.Cleanup(func() { cc.Close() })
				}
			}()
			tc, err := l.Accept(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			static, pub := newKey(t)
			actx, acancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer acancel()
			_, err = Accept(actx, tc, AcceptOptions{Protocol: xxInst, Static: static, Authorizer: allowAll{"alice", pub}})
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, noise.ErrProtocolMismatch) {
				t.Fatalf("accept: %v", err)
			}
		})
	}
}
