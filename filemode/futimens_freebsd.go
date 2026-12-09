package filemode

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// futimens sets a descriptor's times with nanosecond precision
// (futimens(2), which x/sys/unix does not wrap on FreeBSD).
func futimens(fd int, ts []unix.Timespec) error {
	_, _, e := unix.Syscall(unix.SYS_FUTIMENS, uintptr(fd), uintptr(unsafe.Pointer(&ts[0])), 0)
	if e != 0 {
		return e
	}
	return nil
}
