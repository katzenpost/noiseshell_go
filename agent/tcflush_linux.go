package agent

import "golang.org/x/sys/unix"

// discardInput is tcflush(fd, TCIFLUSH).
func discardInput(fd int) error {
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}
