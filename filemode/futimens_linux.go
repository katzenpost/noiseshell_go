package filemode

import "golang.org/x/sys/unix"

// futimens sets a descriptor's times with nanosecond precision.
func futimens(fd int, ts []unix.Timespec) error {
	return unix.UtimesNanoAt(fd, "", ts, unix.AT_EMPTY_PATH)
}
