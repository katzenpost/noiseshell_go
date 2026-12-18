package predict

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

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

// With the server silent past ServerLateThreshold the top row shows the
// banner, counting up; the first output takes it down and the terminal is
// the server's again. Never draws it too.
func TestTerminalBanner(t *testing.T) {
	for _, mode := range []Mode{Adaptive, Never} {
		var out bytes.Buffer
		tm := NewTerminal(&out, 50, 4, mode)
		now := tm.Engine().Now()
		tm.Engine().Now = func() time.Time { return now }
		real, server := term.NewScreen(50, 4), term.NewScreen(50, 4)
		output := func(s string) {
			server.Write([]byte(s))
			tm.Output([]byte(s), 0)
			real.Write(out.Bytes())
			out.Reset()
		}
		output("top line\r\n$ ")
		now = now.Add(ServerLateThreshold - time.Millisecond)
		tm.Tick()
		if out.Len() != 0 {
			t.Fatalf("%v: banner early: %q", mode, out.Bytes())
		}
		now = now.Add(2 * time.Second)
		tm.Tick()
		real.Write(out.Bytes())
		out.Reset()
		want := fmt.Sprintf(BannerFormat, 8)
		var got strings.Builder
		for c := range len(want) {
			got.WriteString(real.Cell(0, c).Content)
		}
		if got.String() != want || real.Cell(0, 0).Rend.Attrs&term.AttrInverse == 0 {
			t.Fatalf("%v: top row %q", mode, got.String())
		}
		if r, c := real.Cursor(); r != 1 || c != 2 {
			t.Fatalf("%v: cursor moved to %d,%d", mode, r, c)
		}
		output("x")
		if !screensEqual(real, server) {
			t.Fatalf("%v: banner not taken down", mode)
		}
	}
}

// A late note follows the banner's count, wrapped at spaces onto the rows
// below it; the first output takes every row of it down.
func TestTerminalBannerLateNote(t *testing.T) {
	const cols, rows = 40, 6
	var out bytes.Buffer
	tm := NewTerminal(&out, cols, rows, Never)
	tm.SetLateNote("This session cannot follow a network change: reconnect.")
	now := tm.Engine().Now()
	tm.Engine().Now = func() time.Time { return now }
	real, server := term.NewScreen(cols, rows), term.NewScreen(cols, rows)
	output := func(s string) {
		server.Write([]byte(s))
		tm.Output([]byte(s), 0)
		real.Write(out.Bytes())
		out.Reset()
	}
	output("top line\r\nsecond\r\n$ ")
	now = now.Add(8 * time.Second)
	tm.Tick()
	real.Write(out.Bytes())
	out.Reset()
	want := []string{
		"noisesh: Last contact 8 seconds ago.",
		"This session cannot follow a network",
		"change: reconnect.",
	}
	for row, w := range want {
		var got strings.Builder
		for c := range cols {
			got.WriteString(real.Cell(row, c).Content)
		}
		if s := strings.TrimRight(got.String(), " "); s != w {
			t.Errorf("row %d: %q, want %q", row, s, w)
		}
		if real.Cell(row, cols-1).Rend.Attrs&term.AttrInverse == 0 {
			t.Errorf("row %d: banner not padded to the width", row)
		}
	}
	if c := real.Cell(len(want), 0); c.Rend.Attrs&term.AttrInverse != 0 {
		t.Errorf("banner drawn on row %d", len(want))
	}
	if r, c := real.Cursor(); r != 2 || c != 2 {
		t.Fatalf("cursor moved to %d,%d", r, c)
	}
	output("x")
	if !screensEqual(real, server) {
		t.Fatal("banner not taken down")
	}
}

func TestWrapWords(t *testing.T) {
	for _, tc := range []struct {
		s     string
		width int
		want  []string
	}{
		{"a bb ccc", 4, []string{"a bb", "ccc"}},
		{"a bb ccc", 8, []string{"a bb ccc"}},
		{"abcdefgh ij", 4, []string{"abcdefgh", "ij"}},
		{"  a   b  ", 3, []string{"a b"}},
		{"", 10, nil},
	} {
		if got := wrapWords(tc.s, tc.width); !slices.Equal(got, tc.want) {
			t.Errorf("wrapWords(%q, %d) = %q, want %q", tc.s, tc.width, got, tc.want)
		}
	}
}
