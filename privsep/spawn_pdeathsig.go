//go:build linux || freebsd

package privsep

import "syscall"

// setPdeathsig asks the kernel to SIGKILL the child when the broker dies,
// so no role outlives the supervisor (Linux and FreeBSD).
func setPdeathsig(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGKILL }
