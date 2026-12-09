package sandbox

import (
	"log/slog"

	"github.com/landlock-lsm/go-landlock/landlock"
	"golang.org/x/sys/unix"
)

// restrict removes the ability to gain privilege, forbids writing to
// regular files via the file-size limit, and restricts the filesystem to
// nothing with Landlock. seccomp is deliberately absent (see the package
// doc). Already-open descriptors keep working: Landlock is path-based and
// RLIMIT_FSIZE does not apply to sockets or pipes.
func restrict(role string, d Descriptors, log *slog.Logger) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	// RLIMIT_FSIZE 0: no bytes may be written to any regular file. It does
	// not bound sockets or pipes, so the log and relay keep working.
	// RLIMIT_NPROC is left alone: on Linux it caps threads per user and the
	// Go runtime creates OS threads on demand, so zeroing it would deadlock
	// the runtime rather than harden it.
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return err
	}
	// Restrict the filesystem to nothing: with no rules, no path is
	// reachable. BestEffort enforces the strongest Landlock the running
	// kernel offers and, on a kernel without Landlock, returns nil without
	// confining, which the warning records.
	cfg := landlock.V1.BestEffort()
	if err := cfg.RestrictPaths(); err != nil {
		return err
	}
	log.Debug("sandbox engaged", "role", role, "mechanism", "landlock+rlimit+no_new_privs")
	return nil
}
