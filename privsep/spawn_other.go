//go:build !linux && !freebsd

package privsep

import "syscall"

// setPdeathsig is a no-op where the OS has no parent-death signal; the
// broker SIGKILLs its children on shutdown instead.
func setPdeathsig(a *syscall.SysProcAttr) {}
