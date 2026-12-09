package filemode

import (
	"testing"

	"golang.org/x/sys/unix"
)

func syscallMkfifo(path string) error { return unix.Mkfifo(path, 0o600) }

// umask reports the process umask (set and restored).
func umask(t *testing.T) uint32 {
	t.Helper()
	m := unix.Umask(0)
	unix.Umask(m)
	return uint32(m)
}
