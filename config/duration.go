package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrDuration is a duration value that does not parse or is negative.
var ErrDuration = errors.New(`config: duration must be like "90m", "720h" or "30d", and not negative`)

// daySuffix marks a whole number of days, which time.ParseDuration lacks.
const daySuffix = "d"

// Duration is a TOML string holding a time.ParseDuration value ("90m",
// "720h") or a whole number of days ("30d").
type Duration time.Duration

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	s := string(b)
	if n, ok := strings.CutSuffix(s, daySuffix); ok {
		days, err := strconv.ParseUint(n, 10, 16)
		if err != nil {
			return fmt.Errorf("%w: %q", ErrDuration, s)
		}
		*d = Duration(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return fmt.Errorf("%w: %q", ErrDuration, s)
	}
	*d = Duration(v)
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}
