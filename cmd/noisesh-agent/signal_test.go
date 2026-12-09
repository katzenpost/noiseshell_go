package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/internal/testutil"
)

// TestStopSignalCleansUp: a stop signal that arrives the moment the agent
// announces itself (the earliest anyone can know its pid) ends it through
// Serve's cleanup: no socket and no lock file are left. The signal is sent
// to this test process from inside the announcement, so there is no
// timing window: were the handler not yet installed, SIGHUP's default
// action would kill the test binary.
func TestStopSignalCleansUp(t *testing.T) {
	for _, sig := range stopSignals {
		t.Run(sig.String(), func(t *testing.T) {
			dir := testutil.ShortTempDir(t)
			t.Setenv(agent.EnvAuthSock, filepath.Join(dir, agent.SocketName))
			err := serve(func(_ *agent.Server, err error) {
				if err != nil {
					t.Errorf("listen: %v", err)
					return
				}
				syscall.Kill(os.Getpid(), sig.(syscall.Signal))
			})
			if err != nil {
				t.Fatal(err)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("left behind after %v: %v", sig, ents)
			}
		})
	}
}
