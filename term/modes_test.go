package term

import (
	"os"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// A fresh pty pair gives a real termios to round-trip modes through.
func openTTY(t *testing.T) *os.File {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	t.Cleanup(func() { ptmx.Close(); tty.Close() })
	return tty
}

func TestModesRoundTrip(t *testing.T) {
	tty := openTTY(t)
	fd := int(tty.Fd())
	m, err := ReadModes(fd)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m[OpECHO]; !ok {
		t.Fatal("ECHO missing")
	}
	if m[OpVINTR] != 3 {
		t.Fatalf("VINTR %d, want ^C", m[OpVINTR])
	}
	// Flip some flags and a control character, apply, read back.
	want := Modes{OpECHO: 1 - m[OpECHO], OpICANON: 1 - m[OpICANON], OpONLCR: 1 - m[OpONLCR], OpVERASE: 0x08, OpIUTF8: 1}
	if err := ApplyModes(fd, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadModes(fd)
	if err != nil {
		t.Fatal(err)
	}
	for op, v := range want {
		if op == OpIUTF8 && iutf8 == 0 {
			if _, ok := got[op]; ok {
				t.Fatal("IUTF8 reported on a platform without it")
			}
			continue
		}
		if got[op] != v {
			t.Errorf("opcode %d: got %d want %d", op, got[op], v)
		}
	}
	// Unmentioned modes are untouched.
	if got[OpISIG] != m[OpISIG] || got[OpVEOF] != m[OpVEOF] {
		t.Fatal("unmentioned modes changed")
	}
	_ = unix.ECHO
}

func TestSizeAndTerm(t *testing.T) {
	tty := openTTY(t)
	ptmx, err := os.OpenFile(tty.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer ptmx.Close()
	if err := pty.Setsize(tty, &pty.Winsize{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	s, err := GetSize(int(tty.Fd()))
	if err != nil || s.Cols != 80 || s.Rows != 24 {
		t.Fatalf("%+v %v", s, err)
	}
	if !IsTerminal(int(tty.Fd())) {
		t.Fatal("tty is not a terminal")
	}
	t.Setenv(EnvTerm, "")
	if Term() != DefaultTerm {
		t.Fatal(Term())
	}
	t.Setenv(EnvTerm, "xterm-256color")
	if Term() != "xterm-256color" {
		t.Fatal(Term())
	}
}
