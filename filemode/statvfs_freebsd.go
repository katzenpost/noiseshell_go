package filemode

import "golang.org/x/sys/unix"

func statvfs(fd int) (*StatvfsResult, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return nil, err
	}
	return &StatvfsResult{
		Bsize: st.Iosize, Frsize: st.Bsize, Blocks: st.Blocks, Bfree: st.Bfree, Bavail: uint64(max(st.Bavail, 0)),
		Files: st.Files, Ffree: uint64(max(st.Ffree, 0)), Favail: uint64(max(st.Ffree, 0)), Namemax: uint64(st.Namemax),
	}, nil
}
