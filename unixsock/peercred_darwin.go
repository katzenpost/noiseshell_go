package unixsock

import "golang.org/x/sys/unix"

// peerCred reads LOCAL_PEERCRED for the uid and LOCAL_PEERPID for the pid.
func peerCred(fd int) (Cred, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Cred{}, err
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return Cred{}, err
	}
	return Cred{UID: int(cred.Uid), PID: pid}, nil
}
