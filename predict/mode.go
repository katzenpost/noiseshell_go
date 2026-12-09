package predict

import "fmt"

// Mode is mosh's --predict display preference.
type Mode uint8

// Modes.
const (
	// Adaptive shows predictions when the round trip is long or a
	// prediction was slow to confirm (the default).
	Adaptive Mode = iota
	// Always shows confirmed-epoch predictions regardless of the triggers.
	Always
	// Never predicts nothing: output passes through untouched.
	Never
	// Experimental shows predictions at once, never starts a new epoch
	// and on an error drops only the offending cell.
	Experimental
)

var modeNames = [...]string{"adaptive", "always", "never", "experimental"}

// String implements fmt.Stringer.
func (m Mode) String() string {
	if int(m) < len(modeNames) {
		return modeNames[m]
	}
	return fmt.Sprintf("mode(%d)", uint8(m))
}

// ParseMode reads a --predict value.
func ParseMode(s string) (Mode, error) {
	for i, n := range modeNames {
		if s == n {
			return Mode(i), nil
		}
	}
	return 0, fmt.Errorf("predict: unknown mode %q (adaptive, always, never or experimental)", s)
}
