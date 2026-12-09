package filemode

import (
	"errors"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// openNoFollow is openat with O_NOFOLLOW: a symlink as the name fails with
// ELOOP (link_loop) rather than being followed.
func openNoFollow(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		// macOS reports a symlink opened with O_NOFOLLOW|O_DIRECTORY as
		// ENOTDIR; it is a refused link, as ELOOP says everywhere else.
		if errors.Is(err, syscall.ENOTDIR) {
			var st unix.Stat_t
			if unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return fd, syscall.ELOOP
			}
		}
		return fd, err
	}
}

// errBadName is the reply for a component the protocol forbids.
var errBadName = &Error{Code: CodeInvalidFilename, Msg: "name must be one non-empty component without '/' or NUL, not '.' or '..'"}

// validName enforces the component rule: the server never interprets a
// path string, so a name is exactly one directory entry.
func validName(name string) error {
	if name == "" || len(name) > MaxNameLen || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errBadName
	}
	return nil
}
