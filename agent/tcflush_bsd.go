//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package agent

import "golang.org/x/sys/unix"

// fread is FREAD from <sys/fcntl.h>: TIOCFLUSH's selector for the input
// queue, as tcflush(fd, TCIFLUSH) passes it.
const fread = 0x1

// discardInput is tcflush(fd, TCIFLUSH).
func discardInput(fd int) error {
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fread)
}
