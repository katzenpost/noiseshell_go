package privsep

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"

	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/sandbox"
)

// handoffMax bounds the handoff message the session reads before the relay.
// The handoff carries the client's static public key (Material.PeerStatic),
// up to 1357856 bytes for Classic McEliece.
const handoffMax = ipc.MaxMessage

var handoffEnc = mustHandoffEnc()

func mustHandoffEnc() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}

// writeHandoff writes a u32be-length-prefixed CBOR Handoff; the relay's
// bytes follow it on the same socket.
func writeHandoff(f *os.File, h Handoff) error {
	b, err := handoffEnc.Marshal(h)
	if err != nil {
		return err
	}
	if len(b) > handoffMax {
		return fmt.Errorf("privsep: handoff of %d bytes", len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := f.Write(hdr[:]); err != nil {
		return err
	}
	_, err = f.Write(b)
	return err
}

// readHandoff reads exactly the handoff off the raw socket, leaving the
// relay bytes for the relay. It must not buffer past the message.
func readHandoff(f *os.File) (*Handoff, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > handoffMax {
		return nil, fmt.Errorf("privsep: handoff length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, err
	}
	var h Handoff
	if err := cbor.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// dup duplicates a descriptor (close-on-exec) so a copy survives when
// another consumer closes the original.
func dup(f *os.File) (*os.File, error) {
	fd, err := unix.Dup(int(f.Fd()))
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), f.Name()+"-dup"), nil
}

// applyTransportSandbox confines the transport role to its sockets and log
// and returns the confinement it observes.
func applyTransportSandbox(sockets []uintptr, datagram bool, log *slog.Logger) (sandbox.Status, error) {
	return sandbox.Restrict(RoleTransport, sandbox.Descriptors{
		WriteOnly: []uintptr{os.Stderr.Fd()},
		ReadWrite: sockets,
		Datagram:  datagram,
	}, log)
}
