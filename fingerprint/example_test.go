package fingerprint_test

import (
	"fmt"

	"github.com/katzenpost/noiseshell_go/fingerprint"
)

func ExampleShow() {
	s, _ := fingerprint.Show("BLAKE2b:YkgUdM/pK2Gw9yExm5Y8WWbWEQN9sRD5B+LYjjqW6oQ", "X448-CTIDH1024-sntrup761-HQC256", false)
	fmt.Print(s)
	// Output:
	// ┌────────────────┐
	// │░░░░██░░░░██░░░░│
	// │  ▓▓  ████  ▓▓  │
	// │  ░░  ████  ░░  │
	// │▓▓██▓▓░░░░▓▓██▓▓│
	// │▓▓████▓▓▓▓████▓▓│
	// │  ░░░░    ░░░░  │
	// │████▓▓████▓▓████│
	// │██▓▓██▓▓▓▓██▓▓██│
	// └────────────────┘
	// BLAKE2b:YkgUdM/pK2Gw9yExm5Y8WWbWEQN9sRD5B+LYjjqW6oQ X448-CTIDH1024-sntrup761-HQC256
	// words: girl doll brush panther naive radio
}
