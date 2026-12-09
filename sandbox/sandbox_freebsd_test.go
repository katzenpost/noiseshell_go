package sandbox

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// After Restrict on FreeBSD the process is in Capsicum capability mode and
// cannot open a file by name. The check runs in a helper subprocess
// because capability mode is irreversible and would confine the test
// binary (and the whole package run) otherwise.
func TestCapsicumBlocksFileOpen(t *testing.T) {
	if os.Getenv("NOISESH_SANDBOX_HELPER") == "1" {
		sandboxHelper()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestCapsicumBlocksFileOpen")
	cmd.Env = append(os.Environ(), "NOISESH_SANDBOX_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
}

func sandboxHelper() {
	// A socket to keep, so the ReadWrite path is exercised too.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		fail("socketpair: " + err.Error())
	}
	sock := os.NewFile(uintptr(fds[0]), "sock")
	if err := Restrict("test", Descriptors{WriteOnly: []uintptr{os.Stderr.Fd()}, ReadWrite: []uintptr{sock.Fd()}}, nil); err != nil {
		fail("Restrict: " + err.Error())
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

func fail(msg string) {
	os.Stderr.WriteString(msg + "\n")
	os.Exit(1)
}
