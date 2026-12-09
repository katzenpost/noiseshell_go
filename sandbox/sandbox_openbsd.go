package sandbox

import (
	"fmt"
	"log/slog"

	"golang.org/x/sys/unix"
)

// restrict pledges the process to "stdio": read and write already-open
// descriptors and little else, no file opening. The role is already past
// every setup step, as on OpenBSD's sshd-auth (research/01 section 1.1).
func restrict(role string, d Descriptors, log *slog.Logger) error {
	if err := unix.PledgePromises("stdio"); err != nil {
		return fmt.Errorf("sandbox: %s: pledge: %w", role, err)
	}
	log.Debug("sandbox engaged", "role", role, "mechanism", "pledge")
	return nil
}
