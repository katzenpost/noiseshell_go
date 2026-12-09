package filemode

import "golang.org/x/sys/unix"

func statvfs(fd int) (*StatvfsResult, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return nil, err
	}
	return &StatvfsResult{
		Bsize: uint64(st.Iosize), Frsize: uint64(st.Bsize), Blocks: st.Blocks, Bfree: st.Bfree, Bavail: st.Bavail,
		Files: st.Files, Ffree: st.Ffree, Favail: st.Ffree, Namemax: MaxNameLen,
	}, nil
}
