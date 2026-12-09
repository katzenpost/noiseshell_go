package filemode

import (
	"os/user"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// names caches uid and gid to name lookups for a server.
type names struct {
	mu     sync.Mutex
	users  map[uint32]string
	groups map[uint32]string
}

func (n *names) user(uid uint32) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.users == nil {
		n.users = map[uint32]string{}
	}
	if s, ok := n.users[uid]; ok {
		return s
	}
	s := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(s); err == nil {
		s = u.Username
	}
	n.users[uid] = s
	return s
}

func (n *names) group(gid uint32) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.groups == nil {
		n.groups = map[uint32]string{}
	}
	if s, ok := n.groups[gid]; ok {
		return s
	}
	s := strconv.FormatUint(uint64(gid), 10)
	if g, err := user.LookupGroupId(s); err == nil {
		s = g.Name
	}
	n.groups[gid] = s
	return s
}

// typeOf maps a stat mode to the type attribute.
func typeOf(mode uint32) uint8 {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return TypeRegular
	case unix.S_IFDIR:
		return TypeDirectory
	case unix.S_IFLNK:
		return TypeSymlink
	case unix.S_IFSOCK:
		return TypeSocket
	case unix.S_IFCHR:
		return TypeCharDevice
	case unix.S_IFBLK:
		return TypeBlockDevice
	case unix.S_IFIFO:
		return TypeFIFO
	}
	return TypeUnknown
}

func timeOf(ts unix.Timespec) *Time {
	return &Time{Sec: int64(ts.Sec), Nsec: uint32(ts.Nsec)}
}

// attrsOf converts a stat result to the attributes in want (type always).
func (n *names) attrsOf(st *unix.Stat_t, want uint32) Attrs {
	mode := uint32(st.Mode)
	a := Attrs{Type: typeOf(mode)}
	if want&WantSize != 0 {
		v := uint64(st.Size)
		a.Size = &v
	}
	if want&WantAlloc != 0 {
		v := uint64(st.Blocks) * blockUnit
		a.Alloc = &v
	}
	if want&WantOwner != 0 {
		v := n.user(uint32(st.Uid))
		a.Owner = &v
	}
	if want&WantGroup != 0 {
		v := n.group(uint32(st.Gid))
		a.Group = &v
	}
	if want&WantMode != 0 {
		v := mode & modeBits
		a.Mode = &v
	}
	if want&WantAtime != 0 {
		a.Atime = timeOf(st.Atim)
	}
	if want&WantMtime != 0 {
		a.Mtime = timeOf(st.Mtim)
	}
	if want&WantCtime != 0 {
		a.Ctime = timeOf(st.Ctim)
	}
	if want&WantBtime != 0 {
		a.Btime = birthTime(st)
	}
	if want&WantNlink != 0 {
		v := uint32(st.Nlink)
		a.Nlink = &v
	}
	return a
}

const (
	// blockUnit is the size st_blocks counts in (POSIX: 512 bytes).
	blockUnit = 512
	// modeBits are the permission and setuid/setgid/sticky bits.
	modeBits = 0o7777
)
