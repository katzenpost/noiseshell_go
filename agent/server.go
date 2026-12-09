package agent

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Server is the agent daemon: it listens on a unix socket and serves the
// identity store. It never writes private key material onto the socket.
type Server struct {
	store *Store
	l     *net.UnixListener
	path  string
	log   *slog.Logger
}

// Listen binds the agent socket at path (0600), removing a stale one.
func Listen(path string, store *Store, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		if alive(path) {
			return nil, errors.New("agent: another agent owns " + path)
		}
		os.Remove(path)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	if err := os.Chmod(path, SocketMode); err != nil {
		l.Close()
		return nil, err
	}
	return &Server{store: store, l: l, path: path, log: log}, nil
}

func alive(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Path is the socket path.
func (s *Server) Path() string { return s.path }

// Serve accepts clients until ctx ends, reaping expired identities on a
// timer. It zeroes the store on return.
func (s *Server) Serve(ctx context.Context) error {
	defer s.store.Close()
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

// serveConn answers requests on one client connection.
func (s *Server) serveConn(c *net.UnixConn) {
	defer c.Close()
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
		if err := s.store.Lock(req.Passphrase); err != nil {
			return fail(err)
		}
		return response{OK: true}
	case opUnlock:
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
