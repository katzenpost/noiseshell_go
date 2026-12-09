package unixsock

import "golang.org/x/sys/unix"

// peerCred reads SO_PEERCRED: the peer's uid and pid.
func peerCred(fd int) (Cred, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return Cred{}, err
	}
	return Cred{UID: int(cred.Uid), PID: int(cred.Pid)}, nil
}
