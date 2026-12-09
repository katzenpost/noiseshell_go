// Package sandbox applies the in-process least-authority mechanism of the
// host platform after a role has finished its setup (PLAN section 4): the
// key and transport roles call Restrict once they hold only the
// descriptors they will ever need and never touch the filesystem again.
//
// The mechanism is the platform's: Capsicum on FreeBSD (cap_enter plus
// per-descriptor rights), Landlock with no_new_privs and rlimits on Linux,
// pledge("stdio") on OpenBSD, and a logged no-op elsewhere. seccomp is not
// used: the Go runtime's syscall set changes across versions, so a
// hand-maintained allowlist is a per-Go-version liability (research/01
// section 1.6); Landlock and Capsicum restrict resources without naming
// syscalls. Each platform is a separate build-tagged implementation behind
// this one function, which is why an interface is not used: the choice is
// the build target, not a value (PLAN section 7a).
package sandbox

import (
	"log/slog"
	"os"
)

// Descriptors are the open files a role keeps when it is restricted.
// WriteOnly holds its log; ReadWrite holds its sockets (the IPC
// socketpairs it talks on and, for the transport role, the listener and
// relay sockets). Nothing else, and no path on the filesystem, is reachable
// afterwards.
type Descriptors struct {
	WriteOnly []*os.File
	ReadWrite []*os.File
}

// Restrict confines the calling process for the named role. It is
// best-effort where the mechanism may be unavailable (Landlock on an old
// kernel): such a case is logged and is not an error. A mechanism that is
// present but fails to engage is an error, because the role expected to be
// confined. role and log are for the warning lines only.
func Restrict(role string, d Descriptors, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return restrict(role, d, log)
}
