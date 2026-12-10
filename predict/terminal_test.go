package predict

import (
	"bytes"
	"testing"

	"github.com/katzenpost/noiseshell_go/term"
)

// screensEqual compares the cells, cursor and pen of two screens.
func screensEqual(a, b *term.Screen) bool {
	cols, rows := a.Size()
	for r := 0; r < rows; r++ {
		for c := 0; c < cols; c++ {
			x, y := a.Cell(r, c), b.Cell(r, c)
			if !x.ContentsMatch(y) || x.Rend != y.Rend {
				return false
			}
		}
	}
	ar, ac := a.Cursor()
	br, bc := b.Cursor()
	return ar == br && ac == bc && a.Pen() == b.Pen() && a.WrapPending() == b.WrapPending()
}

// The real terminal (a second model fed Terminal's output) shows the
// predictions while they are pending and is exactly the server's screen
// once the output has caught up.
func TestTerminalDrawsAndRestores(t *testing.T) {
	var out bytes.Buffer
	tm := NewTerminal(&out, 20, 4, Always)
	real := term.NewScreen(20, 4)
	server := term.NewScreen(20, 4)
	flush := func() {
		real.Write(out.Bytes())
		out.Reset()
	}
	output := func(s string) {
		server.Write([]byte(s))
		tm.Output([]byte(s), tm.Engine().Sent())
		flush()
	}
	output("\x1b[1m$\x1b[m ")
	tm.Input([]byte("a"))
	flush()
	output("a")
	tm.Input([]byte("bc"))
	flush()
	if real.Cell(0, 3).Content != "b" || real.Cell(0, 4).Content != "c" {
		t.Fatalf("predictions not drawn: %q %q", real.Cell(0, 3).Content, real.Cell(0, 4).Content)
	}
	if r, c := real.Cursor(); r != 0 || c != 5 {
		t.Fatalf("cursor %d,%d", r, c)
	}
	// Output that does not yet cover the input: the terminal must be in
	// the server's state when it is written, predictions drawn after.
	server.Write([]byte("\x1b[31m"))
	tm.Output([]byte("\x1b[31m"), 0)
	flush()
	if real.Cell(0, 3).Content != "b" {
		t.Fatal("prediction lost on unrelated output")
	}
	output("bc")
	if !screensEqual(real, server) {
		t.Fatalf("real terminal differs from the server's screen after the echo")
	}
	// A wrong prediction is taken back.
	tm.Input([]byte("d"))
	flush()
	output("X")
	if !screensEqual(real, server) {
		t.Fatal("real terminal differs after a misprediction")
	}
}

// Never passes output through byte for byte and draws nothing.
func TestTerminalNeverIsPassThrough(t *testing.T) {
	var out bytes.Buffer
	tm := NewTerminal(&out, 20, 4, Never)
	want := []byte("\x1b[1m$\x1b[m abc\r\n")
	tm.Input([]byte("abc"))
	tm.Output(want, 3)
	tm.Tick()
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("%q", out.Bytes())
	}
}
