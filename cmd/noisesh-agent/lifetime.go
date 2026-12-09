package main

import (
	"fmt"
	"math"
	"time"
)

// maxLifetime is the longest --lifetime the wire's uint32 seconds holds.
const maxLifetime = math.MaxUint32 * time.Second

// lifetimeSeconds converts --lifetime to the wire's whole seconds. Zero
// (the default) means no lifetime. Anything else must be a whole number
// of seconds from 1s to maxLifetime: a shorter, fractional or longer
// value is an error rather than being truncated (which turned 500ms into
// "no lifetime") or wrapped.
func lifetimeSeconds(d time.Duration) (uint32, error) {
	switch {
	case d == 0:
		return 0, nil
	case d < 0:
		return 0, fmt.Errorf("--%s %v is negative", flagLifetime, d)
	case d < time.Second:
		return 0, fmt.Errorf("--%s %v: a lifetime is at least 1s (0 means none)", flagLifetime, d)
	case d%time.Second != 0:
		return 0, fmt.Errorf("--%s %v is not a whole number of seconds", flagLifetime, d)
	case d > maxLifetime:
		return 0, fmt.Errorf("--%s %v: a lifetime is at most %v", flagLifetime, d, maxLifetime)
	}
	return uint32(d / time.Second), nil
}
