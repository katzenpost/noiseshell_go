//go:build !linux && !freebsd

package filemode

import "golang.org/x/sys/unix"

// futimens falls back to futimes, microsecond precision.
func futimens(fd int, ts []unix.Timespec) error {
	tv := []unix.Timeval{unix.NsecToTimeval(ts[0].Nano()), unix.NsecToTimeval(ts[1].Nano())}
	return unix.Futimes(fd, tv)
}
