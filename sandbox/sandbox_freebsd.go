package sandbox

import (
	"fmt"
	"log/slog"
	"unsafe"

	"golang.org/x/sys/unix"
)

// socketRights are the Capsicum rights a kept socket needs: the aggregate
// client and server socket rights plus datagram send and receive and
// kqueue events (the Go netpoller), and fstat and fcntl, which the runtime
// uses on its descriptors. No file-system rights (lookup, create, open at)
// are granted, so the descriptor cannot reach the tree.
var socketRights = []uint64{
	unix.CAP_READ, unix.CAP_WRITE, unix.CAP_RECV, unix.CAP_SEND,
	unix.CAP_EVENT, unix.CAP_FSTAT, unix.CAP_FCNTL, unix.CAP_SHUTDOWN,
	unix.CAP_GETSOCKOPT, unix.CAP_SETSOCKOPT, unix.CAP_GETPEERNAME,
	unix.CAP_GETSOCKNAME, unix.CAP_ACCEPT, unix.CAP_CONNECT, unix.CAP_BIND,
	unix.CAP_LISTEN, unix.CAP_PEELOFF, unix.CAP_SOCK_CLIENT, unix.CAP_SOCK_SERVER,
}

// writeRights are a log descriptor's: append bytes, and fstat, nothing else.
var writeRights = []uint64{unix.CAP_WRITE, unix.CAP_FSTAT}

// restrict limits each kept descriptor's rights and enters capability
// mode, after which no path can be opened (research/01 section 1.1), then
// verifies it with cap_getmode and a probe open.
func restrict(role string, d Descriptors, log *slog.Logger) (Status, error) {
	if err := limit(d.WriteOnly, writeRights); err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: log rights: %w", role, err)
	}
	if err := limit(d.ReadWrite, socketRights); err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: socket rights: %w", role, err)
	}
	if d.Datagram {
		// A UDP/QUIC listener replies with sendto to each client's
		// address; capability mode forbids that, so the fd rights above
		// are the inner layer and the operator's containment is the rest.
		return Status{
			Mechanism: MechanismCapsicum, Mode: ModePartial, Partial: PartialQUIC,
			Reason: "no capability mode for a datagram (UDP/QUIC) listener; descriptor rights limited",
		}, nil
	}
	if err := unix.CapEnter(); err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: cap_enter: %w", role, err)
	}
	return verify(role)
}

// verify asks the kernel whether the process is in capability mode and
// checks that a path open is refused. cap_enter having returned success
// and the kernel disagreeing is an error, not a degraded mode.
func verify(role string) (Status, error) {
	in, err := capGetmode()
	if err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: cap_getmode: %w", role, err)
	}
	if !in {
		return Status{}, fmt.Errorf("sandbox: %s: cap_getmode reports no capability mode after cap_enter", role)
	}
	if !probeDenied() {
		return Status{}, fmt.Errorf("sandbox: %s: open %s succeeded in capability mode", role, probePath)
	}
	return Status{Mechanism: MechanismCapsicum, Mode: ModeFull, Reason: "cap_getmode=1; path open refused"}, nil
}

// capGetmode is cap_getmode(2). x/sys/unix has CapEnter but no wrapper for
// cap_getmode, so it is the raw syscall.
func capGetmode() (bool, error) {
	var mode uint32
	if _, _, errno := unix.Syscall(unix.SYS_CAP_GETMODE, uintptr(unsafe.Pointer(&mode)), 0, 0); errno != 0 {
		return false, errno
	}
	return mode != 0, nil
}

func limit(fds []uintptr, set []uint64) error {
	rights, err := unix.CapRightsInit(set)
	if err != nil {
		return err
	}
	for _, fd := range fds {
		if err := unix.CapRightsLimit(fd, rights); err != nil {
			return err
		}
	}
	return nil
}
