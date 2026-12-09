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

// EnvDisable turns the sandbox into a logged no-op when set to 1, for
// diagnosing whether a confinement is what broke a role. It is not a
// supported production setting: under the broker's default
// sandbox = "required" it is a startup error; only "best-effort" honours it.
const EnvDisable = "NOISESH_NO_SANDBOX"

// Descriptors are the live descriptor numbers a role keeps when it is
// restricted. WriteOnly holds its log; ReadWrite holds its sockets (the
// IPC socketpairs it talks on and, for the transport role, the listener
// sockets). They are raw fd numbers, not *os.File, because the descriptors
// a role keeps live inside net.Conn and net.Listener values that own them;
// the caller reads the live fd from each (ipc.Conn.RawFD, a kept listener
// dup). Nothing else, and no path on the filesystem, is reachable after
// Restrict.
type Descriptors struct {
	WriteOnly []uintptr
	ReadWrite []uintptr
	// Datagram is true when the role holds a connectionless socket (a
	// UDP/QUIC listener). FreeBSD's Capsicum capability mode forbids
	// sendto to an arbitrary address, which such a server needs on every
	// reply, so the FreeBSD sandbox then limits descriptor rights but does
	// not enter capability mode. It has no effect elsewhere.
	Datagram bool
}

// Mode is how completely a role is confined, as the role itself observed
// after Restrict.
type Mode string

const (
	// ModeFull: the platform mechanism engaged and the role verified it
	// (capability mode, an enforced Landlock domain, a successful pledge).
	ModeFull Mode = "full"
	// ModePartial: a weaker confinement only; Status.Partial names why.
	ModePartial Mode = "partial"
	// ModeNone: the role runs unconfined.
	ModeNone Mode = "none"
)

// Mechanism names reported in Status.
const (
	MechanismCapsicum = "capsicum"
	MechanismLandlock = "landlock"
	MechanismPledge   = "pledge"
	MechanismNone     = "none"
)

// Partial codes: the short reason a role is only partially confined. The
// operator acknowledges one as "<role>-<code>" in the server config
// (sandbox_allow_partial).
const (
	// PartialQUIC: a datagram (UDP/QUIC) listener keeps the FreeBSD
	// transport out of capability mode; only descriptor rights are limited.
	PartialQUIC = "quic"
	// PartialNoLandlock: the Linux kernel offers no Landlock, so only
	// no_new_privs and RLIMIT_FSIZE apply.
	PartialNoLandlock = "no-landlock"
)

// PartialCodes lists every Partial code a role may report.
var PartialCodes = []string{PartialQUIC, PartialNoLandlock}

// Status is a role's own report of its confinement after Restrict. It is
// verified where the platform allows it, by querying the kernel
// (cap_getmode; the Landlock ABI and no_new_privs) and by a probe open of
// "/" that must be refused, not inferred from Restrict having returned.
type Status struct {
	Mechanism string
	Mode      Mode
	// Reason is a human-readable detail for the log.
	Reason string
	// Partial is the code for ModePartial, empty otherwise.
	Partial string
}

// probePath is opened after confinement to verify that no path is
// reachable any more.
const probePath = "/"

// probeDenied reports whether opening probePath is refused, as it must be
// once the filesystem is out of reach.
func probeDenied() bool {
	f, err := os.Open(probePath)
	if err != nil {
		return true
	}
	f.Close()
	return false
}

// Restrict confines the calling process for the named role and returns
// the confinement it then observes. A mechanism that may be unavailable
// (Landlock on an old kernel) is reported as ModePartial and a platform
// without one as ModeNone; neither is an error here, the broker's sandbox
// policy decides. A mechanism that is present but fails to engage is an
// error, because the role expected to be confined. role and log are for
// the log lines only.
func Restrict(role string, d Descriptors, log *slog.Logger) (Status, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if os.Getenv(EnvDisable) == "1" {
		log.Warn("sandbox disabled by environment", "role", role, "env", EnvDisable)
		return Status{Mechanism: MechanismNone, Mode: ModeNone, Reason: "disabled by " + EnvDisable + "=1"}, nil
	}
	st, err := restrict(role, d, log)
	if err != nil {
		return Status{}, err
	}
	switch st.Mode {
	case ModeFull:
		log.Info("sandbox engaged", "role", role, "mechanism", st.Mechanism, "detail", st.Reason)
	case ModePartial:
		log.Warn("sandbox partial", "role", role, "mechanism", st.Mechanism, "partial", st.Partial, "reason", st.Reason)
	default:
		log.Warn("sandbox not engaged; role runs unconfined", "role", role, "reason", st.Reason)
	}
	return st, nil
}
