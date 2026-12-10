package sandbox

import (
	"fmt"
	"log/slog"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsys "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"
)

// restrict removes the ability to gain privilege, forbids writing to
// regular files via the file-size limit, and restricts the filesystem to
// nothing with Landlock. seccomp is deliberately absent (see the package
// doc). Already-open descriptors keep working: Landlock is path-based and
// RLIMIT_FSIZE does not apply to sockets or pipes.
func restrict(role string, d Descriptors, log *slog.Logger) (Status, error) {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return Status{}, err
	}
	// RLIMIT_FSIZE 0: no bytes may be written to any regular file. It does
	// not bound sockets or pipes, so the log and relay keep working.
	// RLIMIT_NPROC is left alone: on Linux it caps threads per user and the
	// Go runtime creates OS threads on demand, so zeroing it would deadlock
	// the runtime rather than harden it.
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return Status{}, err
	}
	// Restrict the filesystem to nothing: with no rules, no path is
	// reachable. BestEffort enforces the strongest Landlock the running
	// kernel offers and, on a kernel without Landlock, returns nil without
	// confining, which verify reports as partial.
	cfg := landlock.V1.BestEffort()
	if err := cfg.RestrictPaths(); err != nil {
		return Status{}, err
	}
	return verify(role)
}

// verify reads no_new_privs back, asks the kernel for its Landlock ABI and
// checks that a path open is refused. Linux has no call that reports
// whether the calling process is inside a Landlock domain, so the probe is
// the proof that the domain is enforced.
func verify(role string) (Status, error) {
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: PR_GET_NO_NEW_PRIVS: %w", role, err)
	}
	if nnp != 1 {
		return Status{}, fmt.Errorf("sandbox: %s: no_new_privs is %d after setting it", role, nnp)
	}
	abi, err := llsys.LandlockGetABIVersion()
	if err != nil || abi < 1 {
		return Status{
			Mechanism: MechanismLandlock, Mode: ModePartial, Partial: PartialNoLandlock,
			Reason: fmt.Sprintf("kernel offers no Landlock (%v); no_new_privs and RLIMIT_FSIZE=0 only", err),
		}, nil
	}
	if !probeDenied() {
		return Status{
			Mechanism: MechanismLandlock, Mode: ModePartial, Partial: PartialNoLandlock,
			Reason: fmt.Sprintf("Landlock ABI %d present but open %s succeeded; no_new_privs and RLIMIT_FSIZE=0 only", abi, probePath),
		}, nil
	}
	return Status{Mechanism: MechanismLandlock, Mode: ModeFull, Reason: fmt.Sprintf("Landlock ABI %d enforced (path open refused); no_new_privs=1; RLIMIT_FSIZE=0", abi)}, nil
}
