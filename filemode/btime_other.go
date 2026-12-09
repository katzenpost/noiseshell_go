//go:build !freebsd && !darwin && !netbsd

package filemode

import "golang.org/x/sys/unix"

// birthTime is not provided where stat has no birth time.
func birthTime(*unix.Stat_t) *Time { return nil }
