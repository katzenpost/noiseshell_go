package unixsock

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// xucredVersion is XUCRED_VERSION, the only struct xucred layout read.
const xucredVersion = 0

// peerCred reads LOCAL_PEERCRED: the uid, and the pid FreeBSD 13 and
// later store in the struct's final union (cr_pid), which x/sys/unix
// leaves as an unnamed pointer-sized field. A zero pid (an older kernel)
// is an error, so the pid is never guessed.
func peerCred(fd int) (Cred, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Cred{}, err
	}
	if cred.Version != xucredVersion {
		return Cred{}, errors.New("unixsock: unknown xucred version")
	}
	off := unsafe.Sizeof(*cred) - unsafe.Sizeof(uintptr(0))
	pid := *(*int32)(unsafe.Add(unsafe.Pointer(cred), off))
	if pid <= 0 {
		return Cred{}, errors.New("unixsock: the kernel reports no peer pid (FreeBSD 13 or later needed)")
	}
	return Cred{UID: int(cred.Uid), PID: int(pid)}, nil
}
