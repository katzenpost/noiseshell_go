package filemode

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// openBeneath opens name relative to dirfd with openat2 and
// RESOLVE_BENEATH: symlinks are followed but may not lead above dirfd, and
// magic links (/proc) are refused. A kernel without openat2 falls back to
// openat with O_NOFOLLOW, which follows nothing.
func openBeneath(dirfd int, name string, flags int, mode uint32) (int, error) {
	how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS}
	for {
		fd, err := unix.Openat2(dirfd, name, &how)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EXDEV):
			return -1, errEscape
		case errors.Is(err, syscall.ENOSYS):
			return openNoFollow(dirfd, name, flags, mode)
		}
		return -1, err
	}
}
