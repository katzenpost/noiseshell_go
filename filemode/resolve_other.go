//go:build !linux && !freebsd

package filemode

// openBeneath on platforms without a beneath-constrained lookup never
// follows a symlink: with single components and no "..", O_NOFOLLOW is
// what keeps every open under the root.
func openBeneath(dirfd int, name string, flags int, mode uint32) (int, error) {
	return openNoFollow(dirfd, name, flags, mode)
}
