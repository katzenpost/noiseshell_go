// Command noisesh-agent holds decrypted identity keys in memory and performs
// the static key operations of handshakes over a unix socket in
// $XDG_RUNTIME_DIR/noisesh (PLAN section 5, D4). It never forwards. Phase 0:
// skeleton only.
package main

import (
	"fmt"
	"os"

	"github.com/katzenpost/noiseshell_go/internal/cli"
)

const (
	name  = "noisesh-agent"
	short = "identity key agent for noisesh"
	long  = `noisesh-agent decrypts identity key files and answers DH and decapsulation
requests from noisesh with session binding on every request. There is no
agent forwarding.`
)

func main() {
	root := cli.NewRoot(name, short, long)
	root.RunE = cli.Stub
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(cli.ExitFailure)
	}
}
