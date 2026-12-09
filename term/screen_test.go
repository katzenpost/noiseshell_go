package term

import (
	"strings"
	"testing"
)

// row renders a screen row's contents, blanks as spaces, trailing blanks
// trimmed.
func row(s *Screen, r int) string {
	cols, _ := s.Size()
	var b strings.Builder
	for c := 0; c < cols; c++ {
		cell := s.Cell(r, c)
		switch {
		case cell.Width == 0:
		case cell.Content == "":
			b.WriteByte(' ')
		default:
			b.WriteString(cell.Content)
		}
	}
	return strings.TrimRight(b.String(), " ")
}

func TestScreenPrintAndWrap(t *testing.T) {
	s := NewScreen(5, 3)
	s.Write([]byte("hello"))
	if r, c := s.Cursor(); r != 0 || c != 4 || !s.WrapPending() {
		t.Fatalf("cursor %d,%d pending %v", r, c, s.WrapPending())
	}
	s.Write([]byte("!"))
	if row(s, 0) != "hello" || row(s, 1) != "!" {
		t.Fatalf("%q %q", row(s, 0), row(s, 1))
	}
	s.Write([]byte("\r\nab\r\ncd"))
	// The last line scrolled the screen up.
	if row(s, 0) != "!" || row(s, 1) != "ab" || row(s, 2) != "cd" {
		t.Fatalf("%q %q %q", row(s, 0), row(s, 1), row(s, 2))
	}
}

func TestScreenCursorAndErase(t *testing.T) {
	s := NewScreen(10, 4)
	s.Write([]byte("0123456789\x1b[2;3Hab\x1b[1;5H\x1b[K\x1b[2D\x1b[1P"))
	if row(s, 0) != "013" || row(s, 1) != "  ab" {
		t.Fatalf("%q %q", row(s, 0), row(s, 1))
	}
	if r, c := s.Cursor(); r != 0 || c != 2 {
		t.Fatalf("cursor %d,%d", r, c)
	}
	s.Write([]byte("\x1b[2J"))
	if row(s, 0) != "" || row(s, 1) != "" {
		t.Fatal("not erased")
	}
	// Backspace, insert characters, tab.
	s.Write([]byte("\x1b[Habc\b\b\x1b[2@X\tY"))
	if row(s, 0) != "aX bc   Y" {
		t.Fatalf("%q", row(s, 0))
	}
}

func TestScreenSGR(t *testing.T) {
	s := NewScreen(10, 2)
	s.Write([]byte("\x1b[1;4;31;48;5;200mA\x1b[38;2;1;2;3mB\x1b[22;24;39mC\x1b[mD"))
	a, b, c, d := s.Cell(0, 0).Rend, s.Cell(0, 1).Rend, s.Cell(0, 2).Rend, s.Cell(0, 3).Rend
	want := Rendition{Attrs: AttrBold | AttrUnderline, Fg: Color{ColorIndexed, 1}, Bg: Color{ColorIndexed, 200}}
	if a != want {
		t.Fatalf("A %+v", a)
	}
	if b.Fg != (Color{ColorRGB, 0x010203}) {
		t.Fatalf("B %+v", b)
	}
	if c.Attrs != 0 || c.Fg != (Color{}) || c.Bg != want.Bg {
		t.Fatalf("C %+v", c)
	}
	if d != (Rendition{}) {
		t.Fatalf("D %+v", d)
	}
	// SGR round-trips through a fresh screen.
	s2 := NewScreen(4, 1)
	s2.Write([]byte(a.SGR() + "x"))
	if s2.Cell(0, 0).Rend != a {
		t.Fatalf("SGR %q gave %+v", a.SGR(), s2.Cell(0, 0).Rend)
	}
}

func TestScreenWideAndCombining(t *testing.T) {
	s := NewScreen(4, 2)
	s.Write([]byte("a界é"))
	if c := s.Cell(0, 1); c.Content != "界" || c.Width != 2 || s.Cell(0, 2).Width != 0 {
		t.Fatalf("%+v %+v", c, s.Cell(0, 2))
	}
	if c := s.Cell(0, 3); c.Content != "é" {
		t.Fatalf("%q", c.Content)
	}
	// Overwriting half a wide character blanks the other half.
	s.Write([]byte("\x1b[1;3Hx"))
	if s.Cell(0, 1).Content != "" || s.Cell(0, 2).Content != "x" {
		t.Fatalf("%+v %+v", s.Cell(0, 1), s.Cell(0, 2))
	}
}

func TestScreenAltScreenAndRegion(t *testing.T) {
	s := NewScreen(6, 4)
	s.Write([]byte("main\x1b[?1049h"))
	if row(s, 0) != "" {
		t.Fatal("alternate screen not blank")
	}
	s.Write([]byte("\x1b[2;3r\x1b[3;1Hx\n\ny"))
	// Lines feed within rows 2..3 only.
	if row(s, 1) != "" || row(s, 2) != " y" {
		t.Fatalf("%q %q", row(s, 1), row(s, 2))
	}
	s.Write([]byte("\x1b[?1049l"))
	if row(s, 0) != "main" {
		t.Fatalf("main screen %q", row(s, 0))
	}
	if r, c := s.Cursor(); r != 0 || c != 4 {
		t.Fatalf("cursor not restored: %d,%d", r, c)
	}
}

func TestScreenPlainPrinting(t *testing.T) {
	s := NewScreen(4, 2)
	for _, seq := range []string{"\x1b[4h", "\x1b[?6h", "\x1b(0"} {
		s.Write([]byte(seq))
		if s.PlainPrinting() {
			t.Fatalf("%q: plain", seq)
		}
		s.Write([]byte("\x1bc"))
		if !s.PlainPrinting() {
			t.Fatalf("%q: not plain after reset", seq)
		}
	}
	s.Write([]byte("\x1b(0q\x1b(B"))
	if s.Cell(0, 0).Content != "─" {
		t.Fatalf("%q", s.Cell(0, 0).Content)
	}
}

func TestScreenResize(t *testing.T) {
	s := NewScreen(4, 2)
	s.Write([]byte("abcd\r\nef"))
	s.Resize(2, 3)
	if row(s, 0) != "ab" || row(s, 1) != "ef" {
		t.Fatalf("%q %q", row(s, 0), row(s, 1))
	}
	if r, c := s.Cursor(); r != 1 || c != 1 {
		t.Fatalf("cursor %d,%d", r, c)
	}
}
