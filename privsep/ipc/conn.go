package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Type identifies a message. Values are per role protocol (privsep).
type Type uint8

// Errors of the connection.
var (
	// ErrTooLarge is a message over MaxMessage; fatal.
	ErrTooLarge = errors.New("ipc: message exceeds MaxMessage")
	// ErrUnexpectedType is a reply of another type than expected; fatal.
	ErrUnexpectedType = errors.New("ipc: unexpected message type")
	// ErrBody is a body that does not decode as the expected struct.
	ErrBody = errors.New("ipc: malformed message body")
	// ErrNotSocket is a descriptor that is not a unix stream socket.
	ErrNotSocket = errors.New("ipc: descriptor is not a unix socket")
	// ErrClosed is the peer having closed the connection.
	ErrClosed = errors.New("ipc: connection closed")
)

var (
	encMode = mustEncMode()
	decMode = mustDecMode()
)

func mustEncMode() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

func mustDecMode() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   maxNestedLevels,
		MaxMapPairs:       maxMapPairs,
		MaxArrayElements:  maxArrayElements,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}

// Conn is one end of a socketpair.
type Conn struct {
	c  *net.UnixConn
	mu sync.Mutex // serialises Request
	wm sync.Mutex // serialises writes
}

// Pair creates a connected socketpair: a Conn for this process and the
// raw descriptor to hand to a child (exec.Cmd.ExtraFiles).
func Pair() (*Conn, *os.File, error) {
	fds, err := socketpair()
	if err != nil {
		return nil, nil, err
	}
	parent := os.NewFile(uintptr(fds[0]), "ipc-parent")
	child := os.NewFile(uintptr(fds[1]), "ipc-child")
	c, err := New(parent)
	if err != nil {
		child.Close()
		return nil, nil, err
	}
	return c, child, nil
}

// RawPair creates a connected socketpair and returns both ends as files,
// for handing one to each of two children (the transport and the key
// share such a pair, which the broker keeps no end of).
func RawPair() (*os.File, *os.File, error) {
	fds, err := socketpair()
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "ipc-a"), os.NewFile(uintptr(fds[1]), "ipc-b"), nil
}

// New wraps a unix stream socket descriptor (inherited or from Pair). f is
// closed; the Conn owns a duplicate.
func New(f *os.File) (*Conn, error) {
	defer f.Close()
	nc, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("ipc: %w", err)
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		nc.Close()
		return nil, fmt.Errorf("%w: %T", ErrNotSocket, nc)
	}
	return &Conn{c: uc}, nil
}

// Close ends the connection.
func (c *Conn) Close() error { return c.c.Close() }

// RawFD returns the connection's live descriptor number, for the sandbox
// to limit its rights; the connection keeps owning it.
func (c *Conn) RawFD() (uintptr, error) {
	sc, err := c.c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var fd uintptr
	if err := sc.Control(func(f uintptr) { fd = f }); err != nil {
		return 0, err
	}
	return fd, nil
}

// Send writes one message; body nil sends an empty body.
func (c *Conn) Send(t Type, body any) error { return c.SendFD(t, body, nil) }

// SendFD writes one message carrying fd as ancillary data.
func (c *Conn) SendFD(t Type, body any, fd *os.File) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = encMode.Marshal(body); err != nil {
			return err
		}
	}
	if len(b)+1 > MaxMessage {
		return ErrTooLarge
	}
	msg := make([]byte, HeaderSize+len(b))
	binary.BigEndian.PutUint32(msg, uint32(len(b)+1))
	msg[4] = byte(t)
	copy(msg[HeaderSize:], b)
	var oob []byte
	if fd != nil {
		oob = unix.UnixRights(int(fd.Fd()))
	}
	c.wm.Lock()
	defer c.wm.Unlock()
	if oob == nil {
		_, err := c.c.Write(msg)
		return err
	}
	// The header and the start of the body go with the rights; the rest
	// follows on the stream.
	n, _, err := c.c.WriteMsgUnix(msg, oob, nil)
	if err != nil {
		return err
	}
	if n < len(msg) {
		_, err = c.c.Write(msg[n:])
	}
	return err
}

// Recv reads one message. The descriptor, if the message carried one, is
// returned as a File the caller owns. Oversize messages are ErrTooLarge
// and the peer closing is ErrClosed; both end the conversation.
func (c *Conn) Recv() (Type, []byte, *os.File, error) {
	var hdr [HeaderSize]byte
	oob := make([]byte, oobSize)
	n, oobn, _, _, err := c.c.ReadMsgUnix(hdr[:], oob)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return 0, nil, nil, ErrClosed
		}
		return 0, nil, nil, err
	}
	fd, err := parseFD(oob[:oobn])
	if err != nil {
		return 0, nil, nil, err
	}
	fail := func(err error) (Type, []byte, *os.File, error) {
		if fd != nil {
			fd.Close()
		}
		return 0, nil, nil, err
	}
	if n < HeaderSize {
		if _, err := io.ReadFull(c.c, hdr[n:]); err != nil {
			return fail(wrapEOF(err))
		}
	}
	size := binary.BigEndian.Uint32(hdr[:4])
	if size == 0 || size > MaxMessage {
		return fail(fmt.Errorf("%w: %d bytes", ErrTooLarge, size))
	}
	body := make([]byte, size-1)
	if _, err := io.ReadFull(c.c, body); err != nil {
		return fail(wrapEOF(err))
	}
	return Type(hdr[4]), body, fd, nil
}

func wrapEOF(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return ErrClosed
	}
	return err
}

func parseFD(oob []byte) (*os.File, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("ipc: control message: %w", err)
	}
	var fds []int
	for _, m := range msgs {
		got, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		fds = append(fds, got...)
	}
	if len(fds) > MaxFDs {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, fmt.Errorf("ipc: %d descriptors in one message, at most %d", len(fds), MaxFDs)
	}
	if len(fds) == 0 {
		return nil, nil
	}
	unix.CloseOnExec(fds[0])
	return os.NewFile(uintptr(fds[0]), "ipc-passed"), nil
}

// Expect reads the next message, which must be of type want, and decodes
// its body into out (nil to ignore the body). Any other type is
// ErrUnexpectedType, which the caller treats as fatal.
func (c *Conn) Expect(want Type, out any) (*os.File, error) {
	got, body, fd, err := c.Recv()
	if err != nil {
		return nil, err
	}
	if got != want {
		if fd != nil {
			fd.Close()
		}
		return nil, fmt.Errorf("%w: got %d, want %d", ErrUnexpectedType, got, want)
	}
	if out != nil {
		if err := Decode(body, out); err != nil {
			if fd != nil {
				fd.Close()
			}
			return nil, err
		}
	}
	return fd, nil
}

// Request sends one request and waits for its reply of type reply, decoded
// into out. Requests on one Conn are serialised.
func (c *Conn) Request(t Type, body any, reply Type, out any) (*os.File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Send(t, body); err != nil {
		return nil, err
	}
	return c.Expect(reply, out)
}

// Decode decodes a body strictly.
func Decode(body []byte, out any) error {
	if err := decMode.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: %v", ErrBody, err)
	}
	return nil
}

// socketpair creates a connected AF_UNIX stream pair with close-on-exec set
// on both ends portably (SOCK_CLOEXEC is not defined on macOS, so it is set
// with fcntl instead; os/exec clears it for the ends it hands to a child).
func socketpair() ([2]int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return fds, fmt.Errorf("ipc: socketpair: %w", err)
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	return fds, nil
}
