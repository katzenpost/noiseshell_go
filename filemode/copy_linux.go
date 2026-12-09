package filemode

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// copyRange copies up to n bytes with copy_file_range, returning
// errCopyFallback when the kernel or filesystem cannot, so the caller
// loops with read and write instead.
func copyRange(src int, srcOff int64, dst int, dstOff int64, n int64) (int64, error) {
	var total int64
	for total < n {
		chunk := n - total
		if chunk > copyChunk {
			chunk = copyChunk
		}
		m, err := unix.CopyFileRange(src, &srcOff, dst, &dstOff, int(chunk), 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if total == 0 && (errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP)) {
				return 0, errCopyFallback
			}
			return total, err
		}
		if m == 0 {
			break // end of source
		}
		total += int64(m)
	}
	return total, nil
}
