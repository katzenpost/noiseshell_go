//go:build !freebsd && !linux && !openbsd

package sandbox

import "log/slog"

// restrict has no mechanism on this platform (macOS and the rest). The
// role runs unconfined; the operator's outer containment is the only
// layer. The warning records that the inner layer is absent.
func restrict(role string, d Descriptors, log *slog.Logger) error {
	log.Warn("sandbox unavailable on this platform; role runs unconfined", "role", role)
	return nil
}
