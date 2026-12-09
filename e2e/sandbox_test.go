package e2e

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/transport"
)

// mechanismOf is the sandbox mechanism each sandboxed platform reports.
var mechanismOf = map[string]string{"freebsd": "capsicum", "linux": "landlock", "openbsd": "pledge"}

// statusLine is the broker's Info line for one role's sandbox report.
func statusLine(role, mechanism, mode string) string {
	return fmt.Sprintf(`msg="sandbox status" role=%s mechanism=%s mode=%s`, role, mechanism, mode)
}

// waitLog waits for the daemon's stderr to contain s.
func (f *fixture) waitLog(s string) bool {
	for deadline := time.Now().Add(startupWait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if strings.Contains(f.daemonLog(), s) {
			return true
		}
	}
	return false
}

func needSandboxedPrivsep(t *testing.T) {
	t.Helper()
	if !privsepRunnable() {
		t.Skip("needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)")
	}
	if !slices.Contains(sandboxedGOOS, runtime.GOOS) {
		t.Skipf("no sandbox mechanism on %s", runtime.GOOS)
	}
}

// The real daemon's key and transport roles each report full confinement
// with the platform's mechanism, and the broker logs it at Info, under the
// default sandbox = "required".
func TestSandboxRolesReportFull(t *testing.T) {
	defer func() { t.Log(f0.daemonLog()) }()
	needSandboxedPrivsep(t)
	f := start(t, transport.NameTCP, classical)
	mech := mechanismOf[runtime.GOOS]
	for _, role := range []string{"key", "transport"} {
		if want := "level=INFO " + statusLine(role, mech, "full"); !f.waitLog(want) {
			t.Fatalf("no %q in the daemon log:\n%s", want, f.daemonLog())
		}
	}
	if r := f.noisesh(nil, "-o", "ControlMaster=no", f.dest(), "echo", "confined"); r.code != 0 || strings.TrimSpace(string(r.stdout)) != "confined" {
		t.Fatalf("exec through the confined roles: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// Under the default sandbox = "required", NOISESH_NO_SANDBOX=1 is a
// startup error naming the way out, not a silent downgrade.
func TestSandboxRequiredRefusesNoSandboxEnv(t *testing.T) {
	f, cfg := setupServer(t, startOptions{transport: transport.NameTCP, proto: classical, noPrivsep: false}, "")
	stderr, err := f.runDaemon(cfg, startupWait, "NOISESH_NO_SANDBOX=1")
	if err == nil {
		t.Fatalf("noiseshd ran with NOISESH_NO_SANDBOX=1 under required:\n%s", stderr)
	}
	if !strings.Contains(stderr, "NOISESH_NO_SANDBOX=1") || !strings.Contains(stderr, config.SandboxBestEffort) {
		t.Fatalf("refusal does not explain itself:\n%s", stderr)
	}
}

// --no-privsep runs every role unconfined: refused under required.
func TestSandboxRequiredRefusesNoPrivsep(t *testing.T) {
	f, cfg := setupServer(t, startOptions{transport: transport.NameTCP, proto: classical, noPrivsep: true}, "")
	stderr, err := f.runDaemon(cfg, startupWait)
	if err == nil || !strings.Contains(stderr, "--no-privsep") {
		t.Fatalf("noiseshd --no-privsep under required: err %v\n%s", err, stderr)
	}
}
