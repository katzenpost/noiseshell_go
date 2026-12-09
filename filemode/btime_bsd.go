//go:build freebsd || darwin || netbsd

package filemode

import "golang.org/x/sys/unix"

// birthTime is st_birthtim where the platform has it.
func birthTime(st *unix.Stat_t) *Time { return timeOf(st.Btim) }
