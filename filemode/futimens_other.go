//go:build !linux && !freebsd

package filemode

import "golang.org/x/sys/unix"

// futimens falls back to futimes, microsecond precision. The nanoseconds
// are truncated (NsecToTimeval would round up, past the source's time).
func futimens(fd int, ts []unix.Timespec) error {
	tv := []unix.Timeval{toTimeval(ts[0]), toTimeval(ts[1])}
	return unix.Futimes(fd, tv)
}

func toTimeval(ts unix.Timespec) unix.Timeval {
	return unix.NsecToTimeval(ts.Nano() - ts.Nano()%1000)
}
