package sandbox

import (
	"fmt"
	"log/slog"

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
// mode, after which no path can be opened (research/01 section 1.1).
func restrict(role string, d Descriptors, log *slog.Logger) error {
	if err := limit(d.WriteOnly, writeRights); err != nil {
		return fmt.Errorf("sandbox: %s: log rights: %w", role, err)
	}
	if err := limit(d.ReadWrite, socketRights); err != nil {
		return fmt.Errorf("sandbox: %s: socket rights: %w", role, err)
	}
	if d.Datagram {
		// A UDP/QUIC listener replies with sendto to each client's
		// address; capability mode forbids that, so the fd rights above
		// are the inner layer and the operator's containment is the rest.
		log.Warn("sandbox partial: no capability mode for a datagram (UDP/QUIC) listener; descriptor rights limited", "role", role)
		return nil
	}
	if err := unix.CapEnter(); err != nil {
		return fmt.Errorf("sandbox: %s: cap_enter: %w", role, err)
	}
	log.Debug("sandbox engaged", "role", role, "mechanism", "capsicum")
	return nil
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
