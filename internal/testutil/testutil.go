// Package testutil holds helpers shared by the module's tests.
package testutil

import (
	"os"
	"testing"
)

// SocketDirPrefix names the directories ShortTempDir creates.
const SocketDirPrefix = "ns"

// socketDirParent is where ShortTempDir creates them: a short fixed path,
// not os.TempDir, which on macOS is a long /var/folders/... path.
const socketDirParent = "/tmp"

// ShortTempDir returns a fresh directory removed when the test ends,
// short enough that a unix socket path inside it fits sun_path (104 bytes
// on macOS and the BSDs, 108 on Linux). t.TempDir() is not: on macOS it
// lives under /var/folders/... and includes the test name, so bind fails
// with EINVAL. Use it for every test that binds or dials a unix socket.
func ShortTempDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp(socketDirParent, SocketDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
