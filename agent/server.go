package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/unixsock"
)

// Server is the agent daemon: it listens on a unix socket and serves the
// identity store. It never writes private key material onto the socket.
type Server struct {
	store *Store
	l     *unixsock.Listener
	path  string
	log   *slog.Logger
	slots chan struct{} // one token per served connection, MaxConns in all
	uid   int           // the only peer uid served: the agent's own
}

// Listen binds the agent socket at path (SocketMode) through
// unixsock.Listen: the agent holds the flock on path+".lock" for its whole
// life, so a second agent is ErrAgentRunning, and a socket file left by an
// agent that died is unlinked only while holding the lock and only after a
// connect to it fails.
func Listen(path string, store *Store, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	l, err := unixsock.Listen(path, SocketMode)
	if errors.Is(err, unixsock.ErrInUse) {
		return nil, fmt.Errorf("%w: %s", ErrAgentRunning, path)
	}
	if err != nil {
		return nil, err
	}
	return &Server{store: store, l: l, path: path, log: log, slots: make(chan struct{}, MaxConns), uid: ownUID()}, nil
}

// Path is the socket path.
func (s *Server) Path() string { return s.path }

// Serve accepts clients until ctx ends, reaping expired identities on a
// timer. It zeroes the store on return.
func (s *Server) Serve(ctx context.Context) error {
	defer s.store.Close()
	defer s.l.Close()
	go func() {
		<-ctx.Done()
		s.l.Close()
	}()
	go s.reapLoop(ctx)
	for {
		c, err := s.l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveConn(c)
	}
}

func (s *Server) reapLoop(ctx context.Context) {
	t := time.NewTicker(ReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.store.Reap()
		}
	}
}

// serveConn answers requests on one client connection: only a peer of the
// agent's own uid, and only while fewer than MaxConns are being served (a
// client past the cap is closed unanswered).
func (s *Server) serveConn(c *net.UnixConn) {
	defer c.Close()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.log.Warn("refused a client", "reason", "too many connections", "max", MaxConns)
		return
	}
	if err := checkPeerUID(c, s.uid); err != nil {
		s.log.Warn("refused a client", "reason", err)
		return
	}
	for {
		var req request
		if err := readMessage(c, &req); err != nil {
			return
		}
		writeMessage(c, s.handle(&req))
	}
}

// handle dispatches one request. Private key material is never put in a
// reply: only shared secrets and public identity data go back.
func (s *Server) handle(req *request) response {
	switch req.Op {
	case opList:
		return response{OK: true, Identities: s.store.List()}
	case opAdd:
		// The store keeps its own copy; the decoded request's is zeroed.
		defer util.ExplicitBzero(req.Private)
		fp, err := s.store.Add(req.Kind, req.Scheme, req.Comment, req.Private, req.Constraints)
		if err != nil {
			return fail(err)
		}
		s.log.Info("added key", "fingerprint", fp, "scheme", req.Scheme, "confirm", req.Constraints.Confirm, "lifetime_s", req.Constraints.LifetimeSeconds, "hosts", req.Constraints.Hosts)
		return response{OK: true}
	case opRemove:
		if err := s.store.Remove(req.Fingerprint); err != nil {
			return fail(err)
		}
		return response{OK: true}
	case opRemoveAll:
		s.store.RemoveAll()
		return response{OK: true}
	case opLock:
		defer util.ExplicitBzero(req.Passphrase)
		if err := s.store.Lock(req.Passphrase); err != nil {
			return fail(err)
		}
		return response{OK: true}
	case opUnlock:
		defer util.ExplicitBzero(req.Passphrase)
		if err := s.store.Unlock(req.Passphrase); err != nil {
			return fail(err)
		}
		return response{OK: true}
	case opDH:
		s.log.Info("dh", "key", req.Fingerprint, "dest", req.Dest, "binding", bindingString(req.Binding))
		secret, err := s.store.DH(req.Fingerprint, req.Peer, req.Dest, req.Binding)
		if err != nil {
			return fail(err)
		}
		return response{OK: true, Secret: secret}
	case opDecap:
		s.log.Info("decapsulate", "key", req.Fingerprint, "dest", req.Dest, "binding", bindingString(req.Binding))
		secret, err := s.store.Decapsulate(req.Fingerprint, req.Ciphertext, req.Dest, req.Binding)
		if err != nil {
			return fail(err)
		}
		return response{OK: true, Secret: secret}
	}
	return response{OK: false, Err: "agent: unknown operation"}
}

func fail(err error) response { return response{OK: false, Err: err.Error()} }
