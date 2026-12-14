package loginshell

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParsePasswd(t *testing.T) {
	for _, tc := range []struct {
		name, in, user, want string
		err                  error
	}{
		{"getent line", "alice:*:1001:1001:Alice:/home/alice:/usr/local/bin/bash\n", "alice", "/usr/local/bin/bash", nil},
		{"no trailing newline", "alice:x:1:1::/h:/bin/zsh", "alice", "/bin/zsh", nil},
		{"skips others and comments", "# alice:x:1:1::/h:/bin/no\nbob:x:2:2::/b:/bin/ksh\n+alice:::::/bin/nis\nalice:x:1:1::/h:/bin/tcsh\n", "alice", "/bin/tcsh", nil},
		{"prefix is not a match", "alicex:x:1:1::/h:/bin/zsh\n", "alice", "", ErrNotFound},
		{"short line skipped", "alice:x:1:1:/h:/bin/short\nalice:x:1:1::/h:/bin/sh7\n", "alice", "/bin/sh7", nil},
		{"long line skipped", "alice:x:1:1::/h:/bin/zsh:extra\n", "alice", "", ErrNotFound},
		{"empty shell", "alice:x:1:1::/h:\n", "alice", "", ErrNotFound},
		{"blank shell", "alice:x:1:1::/h:  \n", "alice", "", ErrNotFound},
		{"garbage", "not a passwd line\n\n:::\n", "alice", "", ErrNotFound},
		{"empty", "", "alice", "", ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePasswd(strings.NewReader(tc.in), tc.user)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("ParsePasswd = %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestParseDscl(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		err            error
	}{
		{"one line", "UserShell: /bin/zsh\n", "/bin/zsh", nil},
		{"continued", "UserShell:\n /opt/my shell/bin/fish\n", "/opt/my shell/bin/fish", nil},
		{"other keys", "RecordName: alice\nUserShell: /bin/bash\n", "/bin/bash", nil},
		{"no key", "No such key: UserShell\n", "", ErrNotFound},
		{"empty value", "UserShell:\n", "", ErrNotFound},
		{"empty value then unrelated line", "UserShell:\nRecordName: alice\n", "", ErrNotFound},
		{"empty output", "", "", ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseDscl([]byte(tc.in))
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("ParseDscl = %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

// fake records the tool runs a Lookuper makes.
type fake struct {
	tools map[string]bool
	out   string
	err   error
	argv  []string
}

func (f *fake) lookuper(goos, passwd string) *Lookuper {
	return &Lookuper{
		GOOS:   goos,
		Passwd: passwd,
		LookPath: func(n string) (string, error) {
			if f.tools[n] {
				return "/usr/bin/" + n, nil
			}
			return "", exec.ErrNotFound
		},
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("run without a timeout")
			}
			f.argv = append([]string{name}, args...)
			return []byte(f.out), f.err
		},
	}
}

func TestShellGetent(t *testing.T) {
	f := &fake{tools: map[string]bool{getentName: true, dsclName: true}, out: "alice:*:1:1::/h:/usr/local/bin/bash\n"}
	got, err := f.lookuper(darwinGOOS, "/nonexistent").Shell("alice")
	if err != nil || got != "/usr/local/bin/bash" {
		t.Fatalf("Shell = %q, %v", got, err)
	}
	if want := []string{"/usr/bin/getent", "passwd", "alice"}; !reflect.DeepEqual(f.argv, want) {
		t.Fatalf("argv = %q; want %q", f.argv, want)
	}
}

func TestShellGetentFails(t *testing.T) {
	f := &fake{tools: map[string]bool{getentName: true}, err: errors.New("exit status 2")}
	if _, err := f.lookuper("linux", "").Shell("alice"); err == nil {
		t.Fatal("Shell succeeded on a getent failure")
	}
}

func TestShellDscl(t *testing.T) {
	f := &fake{tools: map[string]bool{dsclName: true}, out: "UserShell: /bin/zsh\n"}
	got, err := f.lookuper(darwinGOOS, "").Shell("alice")
	if err != nil || got != "/bin/zsh" {
		t.Fatalf("Shell = %q, %v", got, err)
	}
	if want := []string{"/usr/bin/dscl", ".", "-read", "/Users/alice", "UserShell"}; !reflect.DeepEqual(f.argv, want) {
		t.Fatalf("argv = %q; want %q", f.argv, want)
	}
}

func TestShellPasswdFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(p, []byte("root:*:0:0::/root:/bin/csh\nalice:*:1:1::/h:/bin/ksh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fake{tools: map[string]bool{dsclName: true}}
	got, err := f.lookuper("freebsd", p).Shell("alice")
	if err != nil || got != "/bin/ksh" {
		t.Fatalf("Shell = %q, %v", got, err)
	}
	if f.argv != nil {
		t.Fatalf("ran %q off macOS without getent", f.argv)
	}
	if _, err := f.lookuper("freebsd", filepath.Join(t.TempDir(), "missing")).Shell("alice"); err == nil {
		t.Fatal("Shell succeeded with no passwd file")
	}
}

func TestShellRejectsNames(t *testing.T) {
	for _, name := range []string{"", "-alice", "--help", "a b", "a:b", "../x", "a/b", "a\nb", "a$b"} {
		f := &fake{tools: map[string]bool{getentName: true}, out: name + ":x:1:1::/h:/bin/zsh\n"}
		if _, err := f.lookuper("linux", "").Shell(name); !errors.Is(err, ErrUserName) {
			t.Errorf("Shell(%q) err = %v; want ErrUserName", name, err)
		}
		if f.argv != nil {
			t.Errorf("Shell(%q) ran %q", name, f.argv)
		}
	}
	for _, name := range []string{"alice", "a.b-c_d", "_svc", "host$", "1user"} {
		f := &fake{tools: map[string]bool{getentName: true}, out: name + ":x:1:1::/h:/bin/zsh\n"}
		if _, err := f.lookuper("linux", "").Shell(name); err != nil {
			t.Errorf("Shell(%q): %v", name, err)
		}
	}
}

// TestLookupHost checks the real lookup against the current account on
// hosts that list it: its shell must be the user database's, whatever
// $SHELL says.
func TestLookupHost(t *testing.T) {
	t.Setenv("SHELL", "/inherited/not/the/account/shell")
	u := os.Getenv("USER")
	if u == "" || !validName.MatchString(u) {
		t.Skip("no usable $USER")
	}
	sh, err := Lookup(u)
	if err != nil {
		t.Skipf("host user database has no shell for %s: %v", u, err)
	}
	if sh == os.Getenv("SHELL") || !filepath.IsAbs(sh) {
		t.Fatalf("Lookup(%s) = %q", u, sh)
	}
}
