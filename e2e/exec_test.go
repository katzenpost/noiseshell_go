package e2e

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/internal/loginshell"
	"github.com/katzenpost/noiseshell_go/transport"
)

func TestExec(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		r := f.noisesh(nil, f.dest(), "true")
		if r.code != 0 || len(r.stdout) != 0 {
			t.Fatalf("true: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		r = f.noisesh(nil, f.dest(), "echo", "hello", "world")
		if r.code != 0 || string(r.stdout) != "hello world\n" {
			t.Fatalf("echo: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		r = f.noisesh(nil, f.dest(), "exit 7")
		if r.code != 7 || len(r.stdout) != 0 {
			t.Fatalf("exit 7: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		// stderr stays separate and stdout carries only remote output.
		r = f.noisesh(nil, "-q", f.dest(), "echo out; echo err 1>&2; exit 2")
		if r.code != 2 || string(r.stdout) != "out\n" || string(r.stderr) != "err\n" {
			t.Fatalf("stderr: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		// Shell without a command, stdin not a tty: a script on stdin.
		r = f.noisesh(strings.NewReader("echo from-shell\nexit 5\n"), "-T", f.dest())
		if r.code != 5 || string(r.stdout) != "from-shell\n" {
			t.Fatalf("shell: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
	})
}

func TestStdinRoundTrip(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		data := make([]byte, 10<<20)
		rand.Read(data)
		r := f.noisesh(bytes.NewReader(data), f.dest(), "cat")
		if r.code != 0 || !bytes.Equal(r.stdout, data) {
			t.Fatalf("cat: code %d, %d bytes back, stderr %q", r.code, len(r.stdout), r.stderr)
		}
	})
}

func TestEnvAndConnectionFailures(t *testing.T) {
	f := start(t, transport.NameQUIC, classical)
	r := f.run(nil, []string{"GIT_PROTOCOL=version=2", "SECRET=x"}, bins.noisesh, "-o", "SendEnv=GIT_PROTOCOL", "-o", "SendEnv=SECRET", f.dest(), "echo \"$GIT_PROTOCOL/$SECRET\"")
	if r.code != 0 || string(r.stdout) != "version=2/\n" {
		t.Fatalf("env: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	// Unknown host: 255 and nothing on stdout.
	r = f.noisesh(nil, "-p", "1", "127.0.0.1", "true")
	if r.code != 255 || len(r.stdout) != 0 {
		t.Fatalf("unknown host: code %d stdout %q", r.code, r.stdout)
	}
	// Wrong user: the server refuses after the handshake, saying only that.
	r = f.noisesh(nil, "-l", "nobody-"+f.user, hostName, "true")
	if r.code != 255 || len(r.stdout) != 0 || !strings.Contains(string(r.stderr), "authentication refused by "+f.address) {
		t.Fatalf("wrong user: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	// Strict checking against an address that is not pinned.
	r = f.noisesh(nil, "-o", "StrictHostKeyChecking=yes", "-p", f.port(), "localhost", "true")
	if r.code != 255 || !strings.Contains(string(r.stderr), "host key unknown") {
		t.Fatalf("strict: code %d stderr %q", r.code, r.stderr)
	}
	// -G never connects and prints the resolved port.
	r = f.noisesh(nil, "-G", "-p", "2222", f.dest())
	if r.code != 0 || !strings.Contains(string(r.stdout), "port 2222\n") {
		t.Fatalf("-G: %d %q", r.code, r.stdout)
	}
}

func (f *fixture) port() string {
	_, port, _ := strings.Cut(f.address, ":")
	return port
}

func TestPQProtocolAndPassphrase(t *testing.T) {
	f := start(t, transport.NameQUIC, pq)
	r := f.noisesh(nil, f.dest(), "echo", "pq")
	if r.code != 0 || string(r.stdout) != "pq\n" {
		t.Fatalf("pq exec: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	// A second identity with a passphrase, given with -i and
	// --passphrase-fd.
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass")
	os.WriteFile(passFile, []byte("open sesame\n"), 0o600)
	idPath := filepath.Join(dir, "id2")
	keygen(t, f.clientHome, append([]string{"key", "new", "--kind", "kem", "--scheme", "MLKEM768-X25519", "--out", idPath, "--passphrase-file", passFile}, fastKDF...)...)
	f.authorize(idPath + ".pub")
	pf, err := os.Open(passFile)
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	cmd := exec.Command(bins.noisesh, "-i", idPath, "--passphrase-fd", "3", f.dest(), "echo", "with-passphrase")
	cmd.Env = homeEnv(f.clientHome)
	cmd.ExtraFiles = []*os.File{pf}
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "with-passphrase\n" {
		t.Fatalf("%v %q", err, out)
	}
	// Without the passphrase and without a terminal it fails cleanly.
	r = f.noisesh(nil, "-i", idPath, f.dest(), "true")
	if r.code != 255 || !strings.Contains(string(r.stderr), "passphrase") {
		t.Fatalf("no passphrase: %d %q", r.code, r.stderr)
	}
}

// TestMcEliece runs pqXX with the largest Classic McEliece KEM, whose
// handshake messages (about 1.3 MiB) need the u32 Noise framing. Under
// privsep the key role decapsulates the McEliece ciphertext through ipc
// and the public keys cross ipc and the session hand-off.
func TestMcEliece(t *testing.T) {
	for _, m := range []struct {
		name      string
		noPrivsep bool
	}{{"privsep", false}, {"no-privsep", true}} {
		t.Run(m.name, func(t *testing.T) {
			if !m.noPrivsep && !privsepRunnable() {
				t.Skip("privsep needs an unprivileged daemon or the root-mode env")
			}
			for _, tr := range []string{transport.NameQUIC, transport.NameTCP} {
				t.Run(tr, func(t *testing.T) {
					f := startMode(t, tr, mceliece, m.noPrivsep)
					r := f.noisesh(nil, f.dest(), "echo", "mceliece")
					if r.code != 0 || string(r.stdout) != "mceliece\n" {
						t.Fatalf("mceliece exec: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
					}
				})
			}
		})
	}
}

// TestSessionRunsAsAccount: a session starts in the account's home
// directory and runs the account's login shell from the user database,
// whatever the daemon's own environment: an rc script starts it from /
// without HOME, and with SHELL=/bin/sh (homeEnv). A shell request runs it
// as a login shell, argv[0] "-" and its base name, as sshd does.
func TestSessionRunsAsAccount(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	home, err := filepath.EvalSymlinks(u.HomeDir)
	if err != nil {
		t.Skipf("account home %q: %v", u.HomeDir, err)
	}
	shell, err := loginshell.Lookup(u.Username)
	if err != nil {
		t.Skipf("login shell of %s: %v", u.Username, err)
	}
	modes := []struct {
		name      string
		noPrivsep bool
	}{{"privsep", false}, {"no-privsep", true}}
	for _, m := range modes {
		if !m.noPrivsep && !privsepRunnable() {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			f := startWith(t, startOptions{transport: transport.NameTCP, proto: classical, noPrivsep: m.noPrivsep, rcStart: true})
			// ps is not last, so no shell runs it in its own place.
			r := f.noisesh(nil, f.dest(), `ps -o comm= -p $$; pwd -P; echo "$SHELL"`)
			want := []string{filepath.Base(shell), home, shell}
			if r.code != 0 || !accountLines(r.stdout, want) {
				t.Fatalf("exec: code %d stdout %q stderr %q, want %q", r.code, r.stdout, r.stderr, want)
			}
			r = f.noisesh(strings.NewReader("ps -o args= -p $$\npwd -P\n"), "-T", f.dest())
			want = []string{"-" + filepath.Base(shell), home}
			if r.code != 0 || !accountLines(r.stdout, want) {
				t.Fatalf("shell: code %d stdout %q stderr %q, want %q", r.code, r.stdout, r.stderr, want)
			}
		})
	}
}

// accountLines reports whether out ends with the want lines; a line
// matches whole, by its first word (FreeBSD ps adds " (comm)" to a
// changed argv[0]) or by its base name (macOS ps prints a path); output the
// account's startup files print before them is ignored.
func accountLines(out []byte, want []string) bool {
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) < len(want) {
		return false
	}
	got = got[len(got)-len(want):]
	for i, w := range want {
		g := strings.TrimSpace(got[i])
		if first, _, _ := strings.Cut(g, " "); g != w && first != w && filepath.Base(g) != w {
			return false
		}
	}
	return true
}
