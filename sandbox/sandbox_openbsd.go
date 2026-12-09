package sandbox

import (
	"fmt"
	"log/slog"

	"golang.org/x/sys/unix"
)

// restrict pledges the process to "stdio": read and write already-open
// descriptors and little else, no file opening. The role is already past
// every setup step, as on OpenBSD's sshd-auth (research/01 section 1.1).
// A pledge cannot be queried afterwards, and a probe open would abort the
// process, so the report rests on pledge(2) having succeeded.
func restrict(role string, d Descriptors, log *slog.Logger) (Status, error) {
	if err := unix.PledgePromises("stdio"); err != nil {
		return Status{}, fmt.Errorf("sandbox: %s: pledge: %w", role, err)
	}
	return Status{Mechanism: MechanismPledge, Mode: ModeFull, Reason: `pledged "stdio" (a pledge cannot be queried)`}, nil
}
