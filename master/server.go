package master

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/unixsock"
)

// Handler runs one passed-in session on the master's connection and
// returns the remote exit code. stdio holds the client's descriptors;
// resize delivers its window size changes.
type Handler func(ctx context.Context, req Request, stdio session.Stdio, resize <-chan channel.Winch) (int, error)

// Server is a listening master.
type Server struct {
	path string
	l    *unixsock.Listener // owns the path (flock) until Close
	// OpenFile opens a file channel on the master's connection for a thin
	// client's KindFile request; nil refuses such requests. Set before
	// Serve.
	OpenFile func(ctx context.Context) (io.ReadWriteCloser, error)

	mu      sync.Mutex
	active  int           // connections counted and being served
	closing bool          // Drain found active at 0: no connection is counted again
	idle    chan struct{} // closed and replaced whenever active drops to 0

	// afterAccept, if set, runs between accepting a connection and
	// counting it; tests use it to hold a connection in that window.
	afterAccept func()
}

// Listen becomes the master for path through unixsock.Listen: it takes the
// owner lock (ErrInUse if another master holds it), removes a stale socket
// file left by a master that died (only after a connect to it fails) and
// binds the socket. The lock is held until Close.
func Listen(path string) (*Server, error) {
	l, err := unixsock.Listen(path, SocketMode)
	if errors.Is(err, unixsock.ErrInUse) {
		return nil, fmt.Errorf("%w: %v", ErrInUse, err)
	}
	if err != nil {
		return nil, err
	}
	return &Server{path: path, l: l, idle: make(chan struct{})}, nil
}

// ErrInUse: another master already listens on the socket.
var ErrInUse = errors.New("master: another master owns the socket")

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
			if ctx.Err() != nil || s.isClosing() {
				return nil
			}
			return err
		}
		if s.afterAccept != nil {
			s.afterAccept()
		}
		// Counting and the drain's idle check share mu, so a connection
		// is either counted before Drain looks (and Drain waits for it)
		// or refused after (and its client, never sent KindAccepted,
		// connects directly).
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			c.Close()
			continue
		}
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

// Drain ends the master's service: it waits until no passed-in session or
// file channel is running and, in the same critical section that sees
// none, stops counting new ones; then it closes the listener. A client
// connected but not yet counted is hung up on before its request is read
// and, having no KindAccepted, connects directly (ErrNotAccepted). It
// also returns when ctx ends. Model: models/tla_plus/master (MasterIdle).
func (s *Server) Drain(ctx context.Context) {
	for {
		s.mu.Lock()
		if s.active == 0 {
			s.closing = true
			s.mu.Unlock()
			s.l.Close()
			return
		}
		idle := s.idle
		s.mu.Unlock()
		select {
		case <-idle:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

// Close stops listening, removes the socket and the lock file, and then
// releases the owner lock.
func (s *Server) Close() error {
	return s.l.Close()
}

// serveOne receives the request and descriptors, runs the session and
// sends the exit record; a KindFile request instead bridges the socket
// to a file channel.
func (s *Server) serveOne(ctx context.Context, c *net.UnixConn, handle Handler) {
	defer c.Close()
	if checkPeer(c) != nil {
		return // only our own uid may pass a session in
	}
	// Counted: from here Drain waits for this connection, so the client
	// may rely on the master to run its request.
	if rec, err := encode(KindAccepted, struct{}{}); err != nil {
		return
	} else if _, err := c.Write(rec); err != nil {
		return
	}
	req, files, rest, err := recvRequest(c)
	if errors.Is(err, errFileRequest) {
		s.bridgeFile(ctx, c)
		return
	}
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
	if err == nil && kind == KindFile && len(files) == 0 {
		return Request{}, nil, nil, errFileRequest
	}
	if err != nil || kind != KindRequest {
		closeAll()
		return Request{}, nil, nil, fmt.Errorf("%w: first message is kind %d", ErrProtocol, kind)
	}
	if len(files) != PassedFDs {
		return Request{}, nil, nil, fmt.Errorf("%w: session request without descriptors", ErrProtocol)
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
	if len(fds) == 0 {
		return nil, nil // a KindFile request carries none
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

// errFileRequest marks a KindFile first message.
var errFileRequest = errors.New("master: file channel request")

// bridgeFile opens a file channel and copies bytes between it and the
// thin client until either side ends.
func (s *Server) bridgeFile(ctx context.Context, c *net.UnixConn) {
	fail := func(err error) {
		if rec, e := encode(KindExit, Exit{Code: session.ExitNoStatus, Error: err.Error()}); e == nil {
			c.Write(rec)
		}
	}
	if s.OpenFile == nil {
		fail(ErrNoFileChannel)
		return
	}
	ch, err := s.OpenFile(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer ch.Close()
	rec, err := encode(KindExit, Exit{})
	if err != nil {
		return
	}
	if _, err := c.Write(rec); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(ch, c)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, ch)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ErrNoFileChannel: the master does not serve file channels.
var ErrNoFileChannel = errors.New("master: file channels are not available on this connection")
