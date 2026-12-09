package e2e

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/transport"
)

// file runs "noisesh file <args>" with the fixture's client environment.
func (f *fixture) file(args ...string) result {
	f.t.Helper()
	return f.noisesh(nil, append([]string{"file"}, args...)...)
}

// TestFileTransfers moves 10 MiB and a tree of 1000 small files each way
// over every transport in both daemon modes, and exercises ls, stat,
// mkdir and rm.
func TestFileTransfers(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		local := t.TempDir()
		big := make([]byte, 10<<20)
		rand.Read(big)
		src := filepath.Join(local, "big.bin")
		os.WriteFile(src, big, 0o640)
		mtime := time.Unix(1600000000, 0)
		os.Chtimes(src, mtime, mtime)

		// mkdir, put, ls, stat.
		if r := f.file(f.dest() + ":up"); r.code == 0 {
			t.Fatalf("file with no verb succeeded: %q", r.stderr)
		}
		if r := f.file("mkdir", f.dest()+":up"); r.code != 0 {
			t.Fatalf("mkdir: %d %q", r.code, r.stderr)
		}
		r := f.file("put", src, f.dest()+":up/big.bin")
		if r.code != 0 || !strings.Contains(string(r.stderr), "10.0 MiB") {
			t.Fatalf("put: %d %q", r.code, r.stderr)
		}
		got, err := os.ReadFile(filepath.Join(f.fileRoot, "up", "big.bin"))
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("put content: %v %d", err, len(got))
		}
		if st, _ := os.Stat(filepath.Join(f.fileRoot, "up", "big.bin")); st.Mode().Perm() != 0o640 || !st.ModTime().Equal(mtime) {
			t.Fatalf("put attrs %v %v", st.Mode(), st.ModTime())
		}
		r = f.file("ls", "-q", f.dest()+":up")
		if r.code != 0 || !strings.Contains(string(r.stdout), " big.bin\n") || !strings.Contains(string(r.stdout), "-rw-r-----") || len(r.stderr) != 0 {
			t.Fatalf("ls: %d %q %q", r.code, r.stdout, r.stderr)
		}
		r = f.file("stat", f.dest()+":up/big.bin")
		if r.code != 0 || !strings.Contains(string(r.stdout), "size: 10485760\n") || !strings.Contains(string(r.stdout), "type: regular\n") {
			t.Fatalf("stat: %d %q", r.code, r.stdout)
		}
		// get to a directory and to a name; a second get is up to date.
		down := filepath.Join(local, "down")
		os.Mkdir(down, 0o755)
		if r := f.file("get", f.dest()+":up/big.bin", down); r.code != 0 {
			t.Fatalf("get: %d %q", r.code, r.stderr)
		}
		if got, _ := os.ReadFile(filepath.Join(down, "big.bin")); !bytes.Equal(got, big) {
			t.Fatal("get content differs")
		}
		if r := f.file("get", f.dest()+":up/big.bin", filepath.Join(down, "copy")); r.code != 0 {
			t.Fatalf("get named: %d %q", r.code, r.stderr)
		}
		if _, err := os.Stat(filepath.Join(down, "copy")); err != nil {
			t.Fatal(err)
		}
		// A tree of 1000 small files each way.
		tree := filepath.Join(local, "tree")
		for i := 0; i < 1000; i++ {
			d := filepath.Join(tree, fmt.Sprintf("d%02d", i%25))
			os.MkdirAll(d, 0o755)
			os.WriteFile(filepath.Join(d, fmt.Sprintf("f%04d", i)), []byte(fmt.Sprintf("%d\n", i)), 0o644)
		}
		if r := f.file("put", "-q", "-r", tree, f.dest()+":up"); r.code != 0 {
			t.Fatalf("put -r: %d %q", r.code, r.stderr)
		}
		if b, err := os.ReadFile(filepath.Join(f.fileRoot, "up", "tree", "d13", "f0013")); err != nil || string(b) != "13\n" {
			t.Fatalf("put -r content: %q %v", b, err)
		}
		back := filepath.Join(local, "back")
		if r := f.file("get", "-q", "-r", f.dest()+":up/tree", back); r.code != 0 {
			t.Fatalf("get -r: %d %q", r.code, r.stderr)
		}
		var n int
		filepath.WalkDir(back, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				n++
			}
			return nil
		})
		if n != 1000 {
			t.Fatalf("%d files came back", n)
		}
		// rm refuses a directory without -r, removes a tree with it.
		if r := f.file("rm", f.dest()+":up/tree"); r.code == 0 || !strings.Contains(string(r.stderr), "use -r") {
			t.Fatalf("rm dir: %d %q", r.code, r.stderr)
		}
		if r := f.file("rm", "-r", f.dest()+":up/tree"); r.code != 0 {
			t.Fatalf("rm -r: %d %q", r.code, r.stderr)
		}
		if _, err := os.Stat(filepath.Join(f.fileRoot, "up", "tree")); !os.IsNotExist(err) {
			t.Fatal("tree survived rm -r")
		}
		if r := f.file("rm", f.dest()+":up/big.bin"); r.code != 0 {
			t.Fatalf("rm: %d %q", r.code, r.stderr)
		}
	})
}

// TestFileEscapesAndPolicy: paths that would leave the root are refused on
// the client (absolute, ..) and on the server (symlinks out), and a
// read-only server refuses every write.
func TestFileEscapesAndPolicy(t *testing.T) {
	f := start(t, transport.NameTCP, classical)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(f.fileRoot, "leak"))
	os.Symlink(outside, filepath.Join(f.fileRoot, "leakdir"))
	os.WriteFile(filepath.Join(f.fileRoot, "ok"), []byte("fine\n"), 0o644)
	local := t.TempDir()
	for _, p := range []string{"/etc/passwd", "../x", "a/../../x"} {
		if r := f.file("get", f.dest()+":"+p, local); r.code == 0 || !strings.Contains(string(r.stderr), "relative to the file root") {
			t.Fatalf("%s: %d %q", p, r.code, r.stderr)
		}
	}
	if r := f.file("get", f.dest()+":leak", local); r.code == 0 {
		t.Fatalf("symlink out of root was followed: %q", r.stderr)
	}
	if r := f.file("ls", f.dest()+":leakdir"); r.code == 0 {
		t.Fatalf("directory symlink out of root was followed: %q", r.stdout)
	}
	if r := f.file("get", f.dest()+":ok", local); r.code != 0 {
		t.Fatalf("plain get: %d %q", r.code, r.stderr)
	}
	// A server with the default root (the home directory) is not what the
	// fixture configures; a read-only one refuses writes.
	ro := startWith(t, startOptions{transport: transport.NameQUIC, proto: classical, noPrivsep: !privsepRunnable(), fileToml: "read_only = true\ndeny = [\"tree\"]\n"})
	os.WriteFile(filepath.Join(ro.fileRoot, "r"), []byte("r\n"), 0o644)
	if r := ro.file("get", ro.dest()+":r", local); r.code != 0 {
		t.Fatalf("read-only get: %d %q", r.code, r.stderr)
	}
	if r := ro.file("put", filepath.Join(local, "ok"), ro.dest()+":w"); r.code == 0 || !strings.Contains(string(r.stderr), "write protected") {
		t.Fatalf("read-only put: %d %q", r.code, r.stderr)
	}
	if r := ro.file("mkdir", ro.dest()+":d"); r.code == 0 || !strings.Contains(string(r.stderr), "write protected") {
		t.Fatalf("read-only mkdir: %d %q", r.code, r.stderr)
	}
	if r := ro.file("rm", ro.dest()+":r"); r.code == 0 {
		t.Fatalf("read-only rm: %d %q", r.code, r.stderr)
	}
	os.Mkdir(filepath.Join(ro.fileRoot, "d"), 0o755)
	if r := ro.file("get", "-r", ro.dest()+":d", local); r.code == 0 || !strings.Contains(string(r.stderr), "denied") {
		t.Fatalf("denied tree: %d %q", r.code, r.stderr)
	}
}

// TestFileViaMasterAndAgent: a file command joins a running master's
// connection (one handshake for both), and the identity may live in the
// agent.
func TestFileViaMasterAndAgent(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	authenticated := func() int {
		f.logMu.Lock()
		defer f.logMu.Unlock()
		return strings.Count(f.daemonErr.String(), "msg=authenticated")
	}
	os.WriteFile(filepath.Join(f.fileRoot, "shared"), []byte("shared\n"), 0o644)
	before := authenticated()
	first := make(chan result, 1)
	go func() { first <- f.noisesh(nil, f.dest(), "sleep 2; echo first") }()
	time.Sleep(700 * time.Millisecond)
	r := f.file("ls", f.dest())
	if r.code != 0 || !strings.Contains(string(r.stdout), " shared\n") {
		t.Fatalf("ls via master: %d %q %q", r.code, r.stdout, r.stderr)
	}
	local := t.TempDir()
	if r := f.file("get", f.dest()+":shared", local); r.code != 0 {
		t.Fatalf("get via master: %d %q", r.code, r.stderr)
	}
	if r := <-first; r.code != 0 {
		t.Fatalf("first: %d %q", r.code, r.stderr)
	}
	if n := authenticated() - before; n != 1 {
		t.Fatalf("%d handshakes, want 1", n)
	}
	// Agent: the on-disk key is gone, the agent holds it.
	sock, _ := startAgent(t, f)
	addClientKey(t, f, sock)
	r = f.run(nil, []string{agent.EnvAuthSock + "=" + sock}, bins.noisesh, "file", "stat", "-o", "ControlMaster=no", f.dest()+":shared")
	if r.code != 0 || !strings.Contains(string(r.stdout), "size: 7\n") {
		t.Fatalf("stat via agent: %d %q %q", r.code, r.stdout, r.stderr)
	}
}
