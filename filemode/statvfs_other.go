//go:build !linux && !freebsd && !darwin

package filemode

import "syscall"

func statvfs(int) (*StatvfsResult, error) { return nil, syscall.ENOSYS }
