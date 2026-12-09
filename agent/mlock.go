package agent

import "golang.org/x/sys/unix"

// mlock and munlock pin a key's bytes into RAM so they are not written to
// swap. Both are best-effort: a process without the privilege or past
// RLIMIT_MEMLOCK still holds the key, just not locked.
func mlock(b []byte) {
	if len(b) > 0 {
		_ = unix.Mlock(b)
	}
}

func munlock(b []byte) {
	if len(b) > 0 {
		_ = unix.Munlock(b)
	}
}
