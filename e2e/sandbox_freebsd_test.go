//go:build freebsd

package e2e

import (
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// capModeFlag is procstat's credential flag for Capsicum capability mode:
// `procstat -s` prints "C" in its FLAGS column (cr_flags in the libxo
// output) when the process's credential has CRED_FLAG_CAPMODE. ps(1) has
// no field for it: capability mode is a credential flag, not a P_ flag.
const capModeFlag = "C"

// inCapMode asks procstat, from outside the process, whether pid is in
// capability mode.
func inCapMode(t *testing.T, pid int) bool {
	t.Helper()
	out, err := exec.Command("procstat", "--libxo", "json", "-s", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatalf("procstat -s %d: %v", pid, err)
	}
	var v struct {
		Procstat struct {
			Credentials map[string]struct {
				CrFlags string `json:"cr_flags"`
			} `json:"credentials"`
		} `json:"procstat"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("procstat json: %v\n%s", err, out)
	}
	c, ok := v.Procstat.Credentials[strconv.Itoa(pid)]
	if !ok {
		t.Fatalf("procstat has no credentials for %d:\n%s", pid, out)
	}
	return strings.Contains(c.CrFlags, capModeFlag)
}

// The key and tcp transport roles of the real daemon are in capability
// mode as procstat sees them from outside, matching what they reported;
// the broker, which must open files and spawn sessions, is not.
func TestCapsicumRolesVerifiedByProcstat(t *testing.T) {
	needSandboxedPrivsep(t)
	f := start(t, transport.NameTCP, classical)
	for _, role := range []string{"key", "transport"} {
		if !f.waitLog(statusLine(role, "capsicum", "full")) {
			t.Fatalf("no full status for %s:\n%s", role, f.daemonLog())
		}
	}
	key, trans := f.keyPID, f.transportPID()
	if key == 0 || trans == 0 {
		t.Fatalf("role pids key=%d transport=%d", key, trans)
	}
	if !inCapMode(t, key) {
		t.Errorf("key role %d not in capability mode per procstat", key)
	}
	if !inCapMode(t, trans) {
		t.Errorf("transport role %d not in capability mode per procstat", trans)
	}
	if inCapMode(t, f.daemon.Process.Pid) {
		t.Errorf("broker %d in capability mode; the check cannot tell modes apart", f.daemon.Process.Pid)
	}
}

// A QUIC listener keeps the FreeBSD transport out of capability mode. Under
// required that partial confinement must be acknowledged, else the daemon
// refuses to start; acknowledged, procstat shows the key confined and the
// transport not, exactly as reported.
func TestCapsicumQUICPartial(t *testing.T) {
	needSandboxedPrivsep(t)
	t.Run("unacknowledged", func(t *testing.T) {
		f, cfg := setupServer(t, startOptions{transport: transport.NameQUIC, proto: classical, noPrivsep: false}, "")
		stderr, err := f.runDaemon(cfg, startupWait)
		if err == nil || !strings.Contains(stderr, `sandbox_allow_partial = ["transport-quic"]`) {
			t.Fatalf("unacknowledged QUIC partial: err %v\n%s", err, stderr)
		}
	})
	t.Run("acknowledged", func(t *testing.T) {
		f := start(t, transport.NameQUIC, classical)
		if !f.waitLog(statusLine("transport", "capsicum", "partial")) || !f.waitLog(statusLine("key", "capsicum", "full")) {
			t.Fatalf("statuses:\n%s", f.daemonLog())
		}
		if !inCapMode(t, f.keyPID) {
			t.Errorf("key role not in capability mode")
		}
		if inCapMode(t, f.transportPID()) {
			t.Errorf("QUIC transport in capability mode although it reported partial")
		}
	})
}
