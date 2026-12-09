package master

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/session"
)

// Handler runs one passed-in session on the master's connection and
// returns the remote exit code. stdio holds the client's descriptors;
// resize delivers its window size changes.
type Handler func(ctx context.Context, req Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error)

// Server is a listening master.
type Server struct {
	path      string
	l         *net.UnixListener
	lock      *os.File // the owner flock, held until Close
	closeLock sync.Once

	mu     sync.Mutex
	active int
	idle   chan struct{} // closed and replaced whenever active drops to 0
}

// Listen becomes the master for path: it takes the owner lock (ErrInUse if
// another master holds it), removes a stale socket file left by a master
// that died (only after a connect to it fails) and binds the socket. The
// lock is held until Close.
func Listen(path string) (*Server, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := lockOwner(path)
	if err != nil {
		return nil, err
	}
	l, err := listenUnix(path)
	if errors.Is(err, syscall.EADDRINUSE) {
		if err = removeStale(path); err == nil {
			l, err = listenUnix(path)
		}
	}
	if err == nil {
		if err = os.Chmod(path, SocketMode); err != nil {
			l.Close()
		}
	}
	if err != nil {
		unlockOwner(lock, path)
		return nil, err
	}
	return &Server{path: path, l: l, lock: lock, idle: make(chan struct{})}, nil
}

// ErrInUse: another master already listens on the socket.
var ErrInUse = errors.New("master: another master owns the socket")

func listenUnix(path string) (*net.UnixListener, error) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	return l, nil
}

// Path is the socket path.
func (s *Server) Path() string { return s.path }

// Serve accepts thin clients until ctx ends and runs handle for each.
func (s *Server) Serve(ctx context.Context, handle Handler) error {
	go func() {
		<-ctx.Done()
		s.l.Close()
	}()
	for {
		c, err := s.l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.mu.Lock()
		s.active++
		s.mu.Unlock()
		go func() {
			defer s.done()
			s.serveOne(ctx, c, handle)
		}()
	}
}

func (s *Server) done() {
	s.mu.Lock()
	s.active--
	if s.active == 0 {
		close(s.idle)
		s.idle = make(chan struct{})
	}
	s.mu.Unlock()
}

// WaitIdle returns once no passed-in session is running (at once if none
// is) or when ctx ends.
func (s *Server) WaitIdle(ctx context.Context) {
	s.mu.Lock()
	if s.active == 0 {
		s.mu.Unlock()
		return
	}
	idle := s.idle
	s.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// Close stops listening, removes the socket and the lock file, and then
// releases the owner lock.
func (s *Server) Close() error {
	err := s.l.Close()
	s.closeLock.Do(func() { unlockOwner(s.lock, s.path) })
	return err
}

// serveOne receives the request and descriptors, runs the session and
// sends the exit record.
func (s *Server) serveOne(ctx context.Context, c *net.UnixConn, handle Handler) {
	defer c.Close()
	if checkPeer(c) != nil {
		return // only our own uid may pass a session in
	}
	req, files, rest, err := recvRequest(c)
	if err != nil {
		return
	}
	// Bytes after the request in the first read are the start of the
	// winch stream.
	in := io.MultiReader(bytes.NewReader(rest), c)
	defer func() {
		for _, f := range files {
			if f != nil {
				unix.SetNonblock(int(f.Fd()), false)
				f.Close()
			}
		}
	}()
	resize := make(chan channel.Winch, 1)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer close(resize)
		for {
			rec, err := readRecord(in)
			if err != nil {
				cancel()
				return
			}
			kind, body, err := decode(rec)
			if err != nil || kind != KindWinch {
				cancel()
				return
			}
			var w channel.Winch
			if err := decMode.Unmarshal(body, &w); err != nil {
				cancel()
				return
			}
			select {
			case resize <- w:
			default:
				select {
				case <-resize:
				default:
				}
				resize <- w
			}
		}
	}()
	stdio := session.Stdio{Stdin: files[0], Stdout: files[1], Stderr: files[2]}
	code, herr := handle(cctx, req, stdio, resize)
	ex := Exit{Code: code}
	if herr != nil {
		ex.Error = herr.Error()
	}
	if rec, err := encode(KindExit, ex); err == nil {
		c.Write(rec)
	}
}

// recvRequest reads the first record with its ancillary descriptors and
// returns any bytes that followed it in the same read.
func recvRequest(c *net.UnixConn) (Request, []*os.File, []byte, error) {
	buf := make([]byte, MaxMessage+2)
	oob := make([]byte, oobSize)
	n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return Request{}, nil, nil, err
	}
	files, err := parseFDs(oob[:oobn])
	if err != nil {
		return Request{}, nil, nil, err
	}
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	if n < 2 {
		closeAll()
		return Request{}, nil, nil, fmt.Errorf("%w: short first message", ErrProtocol)
	}
	size := int(buf[0])<<8 | int(buf[1])
	if size > MaxMessage {
		closeAll()
		return Request{}, nil, nil, fmt.Errorf("%w: record of %d bytes", ErrProtocol, size)
	}
	for n-2 < size {
		m, err := c.Read(buf[n:])
		if err != nil {
			closeAll()
			return Request{}, nil, nil, err
		}
		n += m
	}
	rec, rest := buf[2:2+size], append([]byte(nil), buf[2+size:n]...)
	kind, body, err := decode(rec)
	if err != nil || kind != KindRequest {
		closeAll()
		return Request{}, nil, nil, fmt.Errorf("%w: first message is kind %d", ErrProtocol, kind)
	}
	var req Request
	if err := decMode.Unmarshal(body, &req); err != nil {
		closeAll()
		return Request{}, nil, nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	return req, files, rest, nil
}

// parseFDs turns the SCM_RIGHTS control message into non-blocking files.
func parseFDs(oob []byte) ([]*os.File, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("%w: control message: %v", ErrProtocol, err)
	}
	var fds []int
	for _, m := range msgs {
		got, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		fds = append(fds, got...)
	}
	if len(fds) != PassedFDs {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, fmt.Errorf("%w: %d descriptors, want %d", ErrProtocol, len(fds), PassedFDs)
	}
	files := make([]*os.File, PassedFDs)
	for i, fd := range fds {
		// Non-blocking so the runtime poller owns it and Close interrupts
		// a pending Read once the session ends.
		unix.SetNonblock(fd, true)
		files[i] = os.NewFile(uintptr(fd), fmt.Sprintf("passed-fd-%d", i))
	}
	return files, nil
}
