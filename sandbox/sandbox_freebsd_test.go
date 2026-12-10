package sandbox

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// helperEnv selects the helper body in the re-executed test binary.
const helperEnv = "NOISESH_SANDBOX_HELPER"

// runHelper re-executes the test binary to run one helper: capability
// mode is irreversible and would confine the test binary (and the whole
// package run) otherwise.
func runHelper(t *testing.T, name string, env ...string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(append(os.Environ(), helperEnv+"="+name), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper %s failed: %v\n%s", name, err, out)
	}
}

// After Restrict on FreeBSD the process is in Capsicum capability mode,
// reports full mode, and cannot open a file by name.
func TestCapsicumBlocksFileOpen(t *testing.T) {
	if os.Getenv(helperEnv) == "full" {
		helperFull()
		return
	}
	runHelper(t, "full")
}

// A datagram listener keeps the process out of capability mode and the
// status says partial, with the code the operator acknowledges.
func TestCapsicumDatagramIsPartial(t *testing.T) {
	if os.Getenv(helperEnv) == "datagram" {
		helperDatagram()
		return
	}
	runHelper(t, "datagram")
}

// NOISESH_NO_SANDBOX=1 reports none and leaves the process unconfined.
func TestDisabledReportsNone(t *testing.T) {
	if os.Getenv(helperEnv) == "disabled" {
		st, err := Restrict("test", Descriptors{}, nil)
		if err != nil || st.Mode != ModeNone {
			fail("disabled: " + string(st.Mode))
		}
		if in, _ := capGetmode(); in {
			fail("in capability mode although disabled")
		}
		os.Exit(0)
	}
	runHelper(t, "disabled", EnvDisable+"=1")
}

func helperFull() {
	sock := socket()
	st, err := Restrict("test", Descriptors{WriteOnly: []uintptr{os.Stderr.Fd()}, ReadWrite: []uintptr{sock.Fd()}}, nil)
	if err != nil {
		fail("Restrict: " + err.Error())
	}
	if st.Mode != ModeFull || st.Mechanism != MechanismCapsicum {
		fail("status " + string(st.Mode) + " " + st.Mechanism)
	}
	if in, err := capGetmode(); err != nil || !in {
		fail("cap_getmode does not report capability mode")
	}
	// Opening any path must now fail.
	if f, err := os.Open("/etc/passwd"); err == nil {
		f.Close()
		fail("open succeeded after cap_enter")
	}
	// The kept socket still works.
	if _, err := sock.Write([]byte("x")); err != nil {
		fail("kept socket write failed: " + err.Error())
	}
	os.Exit(0)
}

func helperDatagram() {
	sock := socket()
	st, err := Restrict("test", Descriptors{ReadWrite: []uintptr{sock.Fd()}, Datagram: true}, nil)
	if err != nil {
		fail("Restrict: " + err.Error())
	}
	if st.Mode != ModePartial || st.Partial != PartialQUIC {
		fail("status " + string(st.Mode) + " " + st.Partial)
	}
	if in, _ := capGetmode(); in {
		fail("in capability mode with a datagram listener")
	}
	os.Exit(0)
}

// socket is a socketpair end to keep, so the ReadWrite path is exercised.
func socket() *os.File {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		fail("socketpair: " + err.Error())
	}
	return os.NewFile(uintptr(fds[0]), "sock")
}

func fail(msg string) {
	os.Stderr.WriteString(msg + "\n")
	os.Exit(1)
}
