package e2e

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/transport"
)

// TestRsync copies a tree with rsync using noisesh as its remote shell.
func TestRsync(t *testing.T) {
	rsync, err := exec.LookPath("rsync")
	if err != nil {
		t.Skip("rsync not installed")
	}
	each(t, func(t *testing.T, f *fixture) {
		root := t.TempDir()
		src, dst := filepath.Join(root, "src"), filepath.Join(root, "dst")
		os.MkdirAll(filepath.Join(src, "sub"), 0o755)
		big := make([]byte, 3<<20)
		rand.Read(big)
		os.WriteFile(filepath.Join(src, "big.bin"), big, 0o644)
		os.WriteFile(filepath.Join(src, "sub", "small.txt"), []byte("small\n"), 0o600)
		// rsync appends "-l user" itself and joins the remote command.
		r := f.run(nil, nil, rsync, "-e", bins.noisesh, "-a", src+"/", f.dest()+":"+dst+"/")
		if r.code != 0 {
			t.Fatalf("rsync: code %d\nstdout %q\nstderr %q", r.code, r.stdout, r.stderr)
		}
		got, err := os.ReadFile(filepath.Join(dst, "big.bin"))
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("big.bin: %d bytes, %v", len(got), err)
		}
		st, err := os.Stat(filepath.Join(dst, "sub", "small.txt"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("small.txt: %v %v", st, err)
		}
		// The reverse direction (sender remote) exercises the other half.
		back := filepath.Join(root, "back")
		r = f.run(nil, nil, rsync, "-e", bins.noisesh, "-a", f.dest()+":"+dst+"/", back+"/")
		if r.code != 0 {
			t.Fatalf("rsync back: code %d stderr %q", r.code, r.stderr)
		}
		if got, _ := os.ReadFile(filepath.Join(back, "big.bin")); !bytes.Equal(got, big) {
			t.Fatal("round trip differs")
		}
	})
}

// TestGitClone clones over ssh:// with GIT_SSH_COMMAND pointing at a
// wrapper that records how git invoked noisesh.
func TestGitClone(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	f := start(t, transport.NameQUIC, classical)
	root := t.TempDir()
	work := filepath.Join(root, "work")
	bare := filepath.Join(root, "repo.git")
	gitEnv := []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e", "GIT_CONFIG_NOSYSTEM=1", "HOME=" + root}
	mustGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(git, args...)
		cmd.Dir = dir
		cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), gitEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	os.MkdirAll(work, 0o755)
	mustGit(work, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(work, "README"), []byte("over noisesh\n"), 0o644)
	mustGit(work, "add", "README")
	mustGit(work, "commit", "-q", "-m", "first")
	mustGit(root, "clone", "-q", "--bare", work, bare)

	// The wrapper logs every argv it is called with, then execs noisesh.
	log := filepath.Join(root, "ssh-calls.log")
	wrapper := filepath.Join(root, "noisesh-wrapper.sh")
	os.WriteFile(wrapper, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\nexec "+bins.noisesh+" \"$@\"\n"), 0o755)

	clone := filepath.Join(root, "clone")
	url := "ssh://" + f.dest() + ":" + f.port() + bare
	cmd := exec.Command(git, "-c", "protocol.version=2", "clone", "-q", url, clone)
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), gitEnv...)
	cmd.Env = append(cmd.Env, "GIT_SSH_COMMAND="+wrapper)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(clone, "README"))
	if err != nil || string(got) != "over noisesh\n" {
		t.Fatalf("clone content %q %v", got, err)
	}
	calls, _ := os.ReadFile(log)
	s := string(calls)
	if !strings.Contains(s, "-G ") {
		t.Fatalf("git did not probe with -G:\n%s", s)
	}
	if !strings.Contains(s, "-o SendEnv=GIT_PROTOCOL") || !strings.Contains(s, "-p "+f.port()) {
		t.Fatalf("git did not pass -p and SendEnv (so it did not treat noisesh as OpenSSH):\n%s", s)
	}
	if !strings.Contains(s, "git-upload-pack '"+bare+"'") {
		t.Fatalf("remote command not joined as git sent it:\n%s", s)
	}
	// Push back through the same path.
	os.WriteFile(filepath.Join(clone, "second"), []byte("2\n"), 0o644)
	cmd = exec.Command(git, "-c", "protocol.version=2", "add", "second")
	cmd.Dir, cmd.Env = clone, append(xdgEnv(f.clientCfg, f.clientDat), gitEnv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	for _, args := range [][]string{{"commit", "-q", "-m", "second"}, {"push", "-q", "origin", "HEAD:main"}} {
		cmd = exec.Command(git, args...)
		cmd.Dir = clone
		cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), gitEnv...)
		cmd.Env = append(cmd.Env, "GIT_SSH_COMMAND="+wrapper)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	cmd = exec.Command(git, "log", "--oneline", "main")
	cmd.Dir = bare
	cmd.Env = append(xdgEnv(f.clientCfg, f.clientDat), gitEnv...)
	out, _ := cmd.Output()
	if !strings.Contains(string(out), "second") {
		t.Fatalf("push did not land:\n%s", out)
	}
}
