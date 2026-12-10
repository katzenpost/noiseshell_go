package predict

import (
	"bytes"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/term"
)

// rig drives a Terminal with a "real" terminal (a model fed everything
// the Terminal writes) and the server's screen (a model fed only the
// server's output). Restored, the real terminal must equal the server's
// screen in every cell and mode.
type rig struct {
	t            *testing.T
	out          bytes.Buffer
	tm           *Terminal
	real, server *term.Screen
}

func newRig(t *testing.T, cols, rows int) *rig {
	r := &rig{t: t, real: term.NewScreen(cols, rows), server: term.NewScreen(cols, rows)}
	r.tm = NewTerminal(&r.out, cols, rows, Always)
	return r
}

func (r *rig) flush() {
	r.real.Write(r.out.Bytes())
	r.out.Reset()
}

// output sends server output; acked says whether it covers the input
// so far.
func (r *rig) output(s string, acked bool) {
	r.server.Write([]byte(s))
	var ack uint64
	if acked {
		ack = r.tm.Engine().Sent()
	}
	if err := r.tm.Output([]byte(s), ack); err != nil {
		r.t.Fatal(err)
	}
	r.flush()
}

func (r *rig) input(s string) {
	if err := r.tm.Input([]byte(s)); err != nil {
		r.t.Fatal(err)
	}
	r.flush()
}

// confirm makes predictions show: one typed character, echoed and acked.
func (r *rig) confirm() {
	r.input("a")
	r.output("a", true)
}

func (r *rig) row(screen *term.Screen, row int) string {
	cols, _ := screen.Size()
	var b strings.Builder
	for c := 0; c < cols; c++ {
		cell := screen.Cell(row, c)
		switch {
		case cell.Width == 0:
		case cell.Content == "":
			b.WriteByte(' ')
		default:
			b.WriteString(cell.Content)
		}
	}
	return b.String()
}

// restored checks the real terminal equals the server's screen once the
// predictions are taken back.
func (r *rig) restored(where string) {
	r.t.Helper()
	if err := r.tm.Restore(); err != nil {
		r.t.Fatal(err)
	}
	r.flush()
	_, rows := r.server.Size()
	for i := 0; i < rows; i++ {
		if a, b := r.row(r.real, i), r.row(r.server, i); a != b {
			r.t.Errorf("%s: row %d real %q, server %q", where, i, a, b)
		}
	}
	if !screensEqual(r.real, r.server) {
		r.t.Errorf("%s: real terminal differs from the server's screen", where)
	}
	if r.real.Modes() != r.server.Modes() {
		r.t.Errorf("%s: modes %+v, server %+v", where, r.real.Modes(), r.server.Modes())
	}
}

// shown reports whether any predicted character is on the real terminal
// where the server has none.
func (r *rig) shown(s string) bool {
	_, rows := r.real.Size()
	for i := 0; i < rows; i++ {
		if strings.Contains(r.row(r.real, i), s) && !strings.Contains(r.row(r.server, i), s) {
			return true
		}
	}
	return false
}

// TestPredictionsDroppedEnteringAltScreen: predictions made on the main
// screen are not drawn over the alternate screen, and nothing of them is
// left on either screen (review item 4).
func TestPredictionsDroppedEnteringAltScreen(t *testing.T) {
	r := newRig(t, 20, 4)
	r.output("$ ", false)
	r.confirm()
	r.input("xyz")
	if !r.shown("xyz") {
		t.Fatal("predictions not drawn")
	}
	r.output("\x1b[?1049h\x1b[H", false)
	if r.shown("x") || r.shown("y") || r.shown("z") {
		t.Fatalf("main-screen predictions drawn on the alternate screen: %q", r.row(r.real, 0))
	}
	r.restored("alternate screen")
	r.output("\x1b[?1049l", false)
	r.restored("back on the main screen")
}

// TestPredictionsDroppedOnScrollRegion: DECSTBM homes the cursor and
// changes what a line feed scrolls; predictions made before it are void.
func TestPredictionsDroppedOnScrollRegion(t *testing.T) {
	r := newRig(t, 20, 6)
	r.output("$ ", false)
	r.confirm()
	r.input("xyz")
	r.output("\x1b[2;4r", false)
	if r.shown("xyz") {
		t.Fatal("predictions kept across a scroll region change")
	}
	if rr, rc := r.real.Cursor(); rr != 0 || rc != 0 {
		t.Fatalf("real cursor %d,%d, the server's is home", rr, rc)
	}
	r.output("\x1b[4;1Hline\n", false)
	r.restored("scroll region")
}

// TestWrapPendingAfterWideChar: the cursor is put back with its wrap
// pending after a wide character in the last two columns without
// breaking that character (review items 4 and 5).
func TestWrapPendingAfterWideChar(t *testing.T) {
	r := newRig(t, 10, 4)
	r.output("$ ", false)
	r.confirm()
	r.input("xy")
	// Output not covering the input fills row 2, ending in a wide
	// character in columns 8 and 9: the wrap is pending there.
	r.output("\x1b[2;1H12345678世", false)
	if !r.server.WrapPending() {
		t.Fatal("setup: no pending wrap")
	}
	r.tm.Tick()
	r.flush()
	if got := r.row(r.real, 1); got != "12345678世" {
		t.Fatalf("row after redraw %q", got)
	}
	r.restored("wrap pending")
	// The pending wrap is real: the next character goes to row 3.
	r.output("!", false)
	r.restored("after the wrap")
}

// TestPredictionsDroppedOnCharsetAndModes: a change of character set,
// autowrap or insert mode voids the predictions.
func TestPredictionsDroppedOnCharsetAndModes(t *testing.T) {
	for _, seq := range []string{"\x1b(0", "\x0e", "\x1b[?7l", "\x1b[4h"} {
		r := newRig(t, 20, 4)
		r.output("$ ", false)
		r.confirm()
		r.input("xyz")
		r.output(seq, false)
		r.output("\x1b(B\x0f\x1b[?7h\x1b[4l", false)
		if r.shown("xyz") {
			t.Errorf("%q: predictions survived the mode change", seq)
		}
		r.restored(seq)
	}
}

// TestPredictionShiftsWideChar: typing before a wide character predicts
// it shifted right whole, and the real terminal gets back exactly the
// server's screen (review item 5).
func TestPredictionShiftsWideChar(t *testing.T) {
	r := newRig(t, 12, 4)
	r.output("$ ", false)
	r.confirm()
	r.output("世界\x1b[4D", true) // the cursor back before 世
	r.input("x")
	if got := r.row(r.real, 0); got != "$ ax世界    " {
		t.Fatalf("predicted row %q", got)
	}
	r.restored("shifted wide characters")
}

// TestPredictionOverContinuationCell: a prediction drawn on the right
// half of a wide character is taken back whole.
func TestPredictionOverContinuationCell(t *testing.T) {
	r := newRig(t, 12, 4)
	r.output("$ ", false)
	r.confirm()
	r.output("世\x1b[1D", true) // the cursor on 世's right half
	r.input("x")
	r.restored("continuation cell")
	r.input("y")
	r.output("", false)
	r.restored("continuation cell after output")
}

// TestResizeWithPredictionsShown: after the terminal shrinks under
// visible predictions, taking them back writes nothing at clamped
// positions, and they are dropped (review item 5).
func TestResizeWithPredictionsShown(t *testing.T) {
	r := newRig(t, 20, 4)
	r.output("$ 0123456789ab", false)
	r.confirm()
	r.input("xyz")
	if !r.shown("xyz") {
		t.Fatal("predictions not drawn")
	}
	// The real terminal resizes first (SIGWINCH comes after).
	r.real.Resize(10, 4)
	r.server.Resize(10, 4)
	if err := r.tm.Resize(10, 4); err != nil {
		t.Fatal(err)
	}
	r.flush()
	if got, want := r.row(r.real, 0), r.row(r.server, 0); got != want {
		t.Fatalf("row 0 after resize %q, server %q", got, want)
	}
	r.tm.Tick()
	r.flush()
	r.restored("resize")
}
