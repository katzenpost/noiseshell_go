package filemode

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// openBeneath opens name relative to dirfd with O_RESOLVE_BENEATH (FreeBSD
// 13+): symlinks are followed but may not lead above dirfd. In Capsicum
// capability mode the same rule already applies to every relative lookup;
// the flag is harmless there.
func openBeneath(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags|unix.O_CLOEXEC|unix.O_RESOLVE_BENEATH, mode)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, unix.ENOTCAPABLE):
			return -1, errEscape
		}
		return -1, err
	}
}
