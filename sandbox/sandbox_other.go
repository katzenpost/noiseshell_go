//go:build !freebsd && !linux && !openbsd

package sandbox

import (
	"log/slog"
	"runtime"
)

// restrict has no mechanism on this platform (macOS and the rest). The
// role runs unconfined; the operator's outer containment is the only
// layer. The broker refuses to run on that unless sandbox = "best-effort".
func restrict(role string, d Descriptors, log *slog.Logger) (Status, error) {
	return Status{Mechanism: MechanismNone, Mode: ModeNone, Reason: "no sandbox mechanism on " + runtime.GOOS}, nil
}
