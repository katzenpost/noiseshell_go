//go:build !linux

package filemode

// copyRange has no kernel copy here; the caller uses the read/write loop.
func copyRange(int, int64, int, int64, int64) (int64, error) { return 0, errCopyFallback }
