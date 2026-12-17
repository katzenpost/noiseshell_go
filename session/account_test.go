package session

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hermeticHome gives a test server without a Home an empty one, so a
// login shell reads no profile of the account running the tests.
func hermeticHome(t *testing.T, opts ServerOptions) ServerOptions {
	t.Helper()
	if opts.Home == "" {
		opts.Home = t.TempDir()
	}
	return opts
}

// realPath is dir with symlinks resolved, as pwd -P prints it.
func realPath(t *testing.T, dir string) string {
	t.Helper()
	p, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// runOut runs req and returns its stdout, failing on a nonzero exit.
func runOut(t *testing.T, opts ServerOptions, req Request, stdin string) string {
	t.Helper()
	var out, errb bytes.Buffer
	code, err := Run(ctx(t), pair(t, opts), req, Stdio{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb}, nil)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v stderr %q", code, err, errb.String())
	}
	return out.String()
}

// A session starts in the account's home, not in the server's directory
// or its $HOME: an rc script starts the daemon from / without HOME.
func TestWorkDirIsAccountHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	opts := ServerOptions{User: "u", Shell: DefaultShell, Home: home}
	want := realPath(t, home) + "\n" + home + "\n"
	if got := runOut(t, opts, Request{Command: `pwd -P; echo "$HOME"`}, ""); got != want {
		t.Fatalf("exec: got %q, want %q", got, want)
	}
	if got := runOut(t, opts, Request{}, "pwd -P\necho \"$HOME\"\n"); got != want {
		t.Fatalf("shell: got %q, want %q", got, want)
	}
}

// An account home that cannot be entered starts the session in /, as
// sshd does, rather than refusing it or using the server's directory.
func TestWorkDirFallsBackToRoot(t *testing.T) {
	t.Chdir(t.TempDir())
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, home := range map[string]string{
		"missing":  filepath.Join(t.TempDir(), "missing"),
		"not-dir":  file,
		"no-enter": noEnterDir(t),
	} {
		t.Run(name, func(t *testing.T) {
			if home == "" {
				t.Skip("root enters any directory")
			}
			got := runOut(t, ServerOptions{User: "u", Shell: DefaultShell, Home: home}, Request{Command: "pwd -P"}, "")
			if got != RootDir+"\n" {
				t.Fatalf("got %q, want %q", got, RootDir+"\n")
			}
		})
	}
}

// noEnterDir is a directory the test process cannot search, or "" as
// root, which can.
func noEnterDir(t *testing.T) string {
	if os.Geteuid() == 0 {
		return ""
	}
	d := filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(d, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(d, 0o700) })
	return d
}

// A shell request runs the shell as a login shell (argv[0] "-sh", so it
// reads the account's profile); an exec request runs it as itself.
func TestShellRequestIsLoginShell(t *testing.T) {
	opts := ServerOptions{User: "u", Shell: DefaultShell}
	argv0 := func(out string) string {
		f := strings.Fields(out)
		if len(f) == 0 {
			t.Fatalf("no ps output")
		}
		return f[0]
	}
	// ps is not last, so the shell does not run it in its own place.
	if got := argv0(runOut(t, opts, Request{}, "ps -o args= -p $$; true\n")); got != LoginShellPrefix+filepath.Base(DefaultShell) {
		t.Fatalf("shell argv[0] %q", got)
	}
	if got := argv0(runOut(t, opts, Request{Command: "ps -o args= -p $$; true"}, "")); got != DefaultShell {
		t.Fatalf("exec argv[0] %q", got)
	}
}
