package term

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"
)

// Screen is a minimal model of a VT100/xterm screen: the grid of cells
// with their renditions, the cursor, the scroll region, the modes that
// change where printing lands, and the alternate screen. It is what the
// client compares its echo predictions against (PLAN section 3.4,
// research/04 part 1) and what it redraws cells from; it is not a
// renderer, keeps no scrollback and ignores everything that does not move
// the cursor or change a cell (titles, colours palettes, mouse modes).
//
// The escape-sequence state machine is charmbracelet/x/ansi's parser;
// this type is the grid behind it.
type Screen struct {
	cols, rows int
	grid       [][]Cell
	other      [][]Cell // the inactive one of main and alternate
	alt        bool

	row, col    int
	wrapPending bool
	pen         Rendition
	saved       savedCursor
	top, bottom int // scroll region, inclusive rows

	insert, origin, noAutowrap bool
	g0Special, g1Special       bool
	shiftOut                   bool
	tabs                       []bool

	parser *ansi.Parser
}

type savedCursor struct {
	row, col    int
	wrapPending bool
	pen         Rendition
	origin      bool
	g0Special   bool
}

// Attr is a set of SGR attributes.
type Attr uint16

// SGR attributes.
const (
	AttrBold Attr = 1 << iota
	AttrFaint
	AttrItalic
	AttrUnderline
	AttrBlink
	AttrInverse
	AttrInvisible
	AttrStrike
)

// ColorKind says how a Color's Value is read.
type ColorKind uint8

// Colour kinds.
const (
	ColorDefault ColorKind = iota
	ColorIndexed           // Value is 0..255
	ColorRGB               // Value is 0xRRGGBB
)

// Color is a foreground or background colour.
type Color struct {
	Kind  ColorKind
	Value uint32
}

// Rendition is a cell's or the pen's attributes and colours.
type Rendition struct {
	Attrs  Attr
	Fg, Bg Color
}

// Cell is one character cell. Width is 1 or 2 for a cell that starts a
// character and 0 for the right half of a wide character. Content is
// empty for a cell never written or erased.
type Cell struct {
	Content string
	Width   uint8
	Rend    Rendition
}

// Blank reports whether the cell shows nothing.
func (c Cell) Blank() bool { return c.Content == "" || c.Content == " " }

// ContentsMatch reports whether two cells show the same character, the
// renditions aside.
func (c Cell) ContentsMatch(o Cell) bool {
	return (c.Blank() && o.Blank()) || c.Content == o.Content
}

// Screen constants.
const (
	// TabWidth is the distance between the initial tab stops.
	TabWidth = 8
	// sgr parameters.
	sgrReset, sgrBold, sgrFaint, sgrItalic, sgrUnderline, sgrBlink = 0, 1, 2, 3, 4, 5
	sgrInverse, sgrInvisible, sgrStrike                            = 7, 8, 9
	sgrNormalIntensity, sgrNoItalic, sgrNoUnderline, sgrNoBlink    = 22, 23, 24, 25
	sgrNoInverse, sgrVisible, sgrNoStrike                          = 27, 28, 29
	sgrFgBase, sgrFgExt, sgrFgDefault                              = 30, 38, 39
	sgrBgBase, sgrBgExt, sgrBgDefault                              = 40, 48, 49
	sgrFgBright, sgrBgBright                                       = 90, 100
	sgrExtIndexed, sgrExtRGB                                       = 5, 2
	// DEC private modes the model follows.
	modeOrigin, modeAutowrap                            = 6, 7
	modeAltScreen, modeAltScreenClear, modeAltSaveClear = 47, 1047, 1049
	// ANSI mode IRM.
	modeInsert = 4
)

// NewScreen returns a blank screen of the given size (at least 1x1).
func NewScreen(cols, rows int) *Screen {
	s := &Screen{parser: ansi.NewParser()}
	s.parser.SetHandler(ansi.Handler{
		Print:     s.print,
		Execute:   s.execute,
		HandleCsi: s.csi,
		HandleEsc: s.esc,
	})
	s.reset(cols, rows)
	return s
}

func (s *Screen) reset(cols, rows int) {
	cols, rows = max(cols, 1), max(rows, 1)
	s.cols, s.rows = cols, rows
	s.grid, s.other, s.alt = newGrid(cols, rows), newGrid(cols, rows), false
	s.row, s.col, s.wrapPending = 0, 0, false
	s.pen = Rendition{}
	s.top, s.bottom = 0, rows-1
	s.insert, s.origin, s.noAutowrap = false, false, false
	s.g0Special, s.g1Special, s.shiftOut = false, false, false
	s.resetTabs()
	s.saved = savedCursor{}
}

func newGrid(cols, rows int) [][]Cell {
	g := make([][]Cell, rows)
	for i := range g {
		g[i] = newRow(cols)
	}
	return g
}

func newRow(cols int) []Cell {
	r := make([]Cell, cols)
	for i := range r {
		r[i].Width = 1
	}
	return r
}

func (s *Screen) resetTabs() {
	s.tabs = make([]bool, s.cols)
	for i := TabWidth; i < s.cols; i += TabWidth {
		s.tabs[i] = true
	}
}

// Write feeds terminal output to the model. It never fails.
func (s *Screen) Write(p []byte) (int, error) {
	for _, b := range p {
		s.parser.Advance(b)
	}
	return len(p), nil
}

// Size is the screen's columns and rows.
func (s *Screen) Size() (cols, rows int) { return s.cols, s.rows }

// Cursor is the cursor's row and column, from 0.
func (s *Screen) Cursor() (row, col int) { return s.row, s.col }

// WrapPending reports that the cursor sits in the last column after a
// character was printed there: the next printable character wraps.
func (s *Screen) WrapPending() bool { return s.wrapPending }

// Pen is the rendition new characters are printed with.
func (s *Screen) Pen() Rendition { return s.pen }

// Cell returns the cell at row, col; outside the screen, a blank cell.
func (s *Screen) Cell(row, col int) Cell {
	if row < 0 || row >= s.rows || col < 0 || col >= s.cols {
		return Cell{Width: 1}
	}
	return s.grid[row][col]
}

// PlainPrinting reports whether a character written at an absolute cursor
// position lands as itself in exactly that cell: no insert mode, no
// origin mode, no line-drawing character set. Overlays are drawn only
// then.
func (s *Screen) PlainPrinting() bool {
	return !s.insert && !s.origin && !s.charsetSpecial()
}

// Resize changes the size, keeping the top-left of the grid and clamping
// the cursor; the scroll region resets to the whole screen.
func (s *Screen) Resize(cols, rows int) {
	cols, rows = max(cols, 1), max(rows, 1)
	if cols == s.cols && rows == s.rows {
		return
	}
	s.grid = resizeGrid(s.grid, cols, rows)
	s.other = resizeGrid(s.other, cols, rows)
	s.cols, s.rows = cols, rows
	s.top, s.bottom = 0, rows-1
	s.row, s.col = min(s.row, rows-1), min(s.col, cols-1)
	s.wrapPending = false
	s.resetTabs()
}

func resizeGrid(g [][]Cell, cols, rows int) [][]Cell {
	out := make([][]Cell, rows)
	for i := range out {
		out[i] = newRow(cols)
		if i < len(g) {
			copy(out[i], g[i])
		}
		// A wide character cut in half by the new edge is blanked.
		if last := out[i][cols-1]; last.Width == 2 {
			out[i][cols-1] = Cell{Width: 1, Rend: last.Rend}
		}
	}
	return out
}

func (s *Screen) charsetSpecial() bool {
	if s.shiftOut {
		return s.g1Special
	}
	return s.g0Special
}

// decSpecial maps the DEC special graphics set onto Unicode.
var decSpecial = map[rune]rune{
	'`': '◆', 'a': '▒', 'f': '°', 'g': '±', 'j': '┘', 'k': '┐', 'l': '┌',
	'm': '└', 'n': '┼', 'o': '⎺', 'p': '⎻', 'q': '─', 'r': '⎼', 's': '⎽',
	't': '├', 'u': '┤', 'v': '┴', 'w': '┬', 'x': '│', 'y': '≤', 'z': '≥',
	'{': 'π', '|': '≠', '}': '£', '~': '·',
}

// RuneWidth is the number of cells r occupies: 0 for combining marks, 2
// for wide characters, otherwise 1.
func RuneWidth(r rune) int { return runewidth.RuneWidth(r) }

func (s *Screen) print(r rune) {
	if s.charsetSpecial() {
		if m, ok := decSpecial[r]; ok {
			r = m
		}
	}
	w := RuneWidth(r)
	if w == 0 {
		// A combining mark joins the character before the cursor.
		row, col := s.row, s.col-1
		if s.wrapPending {
			col = s.col
		}
		if col >= 0 {
			if s.grid[row][col].Width == 0 && col > 0 {
				col--
			}
			s.grid[row][col].Content += string(r)
		}
		return
	}
	if s.wrapPending && !s.noAutowrap {
		s.col = 0
		s.lineFeed()
	}
	s.wrapPending = false
	if w == 2 && s.col == s.cols-1 {
		// No room for both halves: wrap first (xterm), or stay put.
		if s.noAutowrap {
			return
		}
		s.grid[s.row][s.col] = Cell{Width: 1, Rend: s.pen}
		s.col = 0
		s.lineFeed()
	}
	if s.insert {
		s.insertBlanks(w)
	}
	row := s.grid[s.row]
	s.clearWide(s.row, s.col)
	if w == 2 {
		s.clearWide(s.row, s.col+1)
	}
	row[s.col] = Cell{Content: string(r), Width: uint8(w), Rend: s.pen}
	if w == 2 {
		row[s.col+1] = Cell{Width: 0, Rend: s.pen}
	}
	if s.col+w >= s.cols {
		s.col = s.cols - 1
		s.wrapPending = true
		return
	}
	s.col += w
}

// clearWide blanks the other half of a wide character at (row, col)
// before the cell is overwritten.
func (s *Screen) clearWide(row, col int) {
	r := s.grid[row]
	switch {
	case r[col].Width == 2 && col+1 < s.cols:
		r[col+1] = Cell{Width: 1, Rend: r[col+1].Rend}
	case r[col].Width == 0 && col > 0:
		r[col-1] = Cell{Width: 1, Rend: r[col-1].Rend}
	}
}

func (s *Screen) execute(b byte) {
	switch b {
	case ansi.BS:
		if s.wrapPending {
			s.wrapPending = false
		}
		if s.col > 0 {
			s.col--
		}
	case ansi.HT:
		s.wrapPending = false
		s.col = s.nextTab(s.col)
	case ansi.LF, ansi.VT, ansi.FF:
		s.wrapPending = false
		s.lineFeed()
	case ansi.CR:
		s.wrapPending = false
		s.col = 0
	case ansi.SO:
		s.shiftOut = true
	case ansi.SI:
		s.shiftOut = false
	case ansi.IND:
		s.lineFeed()
	case ansi.NEL:
		s.col = 0
		s.lineFeed()
	case ansi.RI:
		s.reverseIndex()
	case ansi.HTS:
		s.tabs[s.col] = true
	}
}

func (s *Screen) nextTab(col int) int {
	for c := col + 1; c < s.cols; c++ {
		if s.tabs[c] {
			return c
		}
	}
	return s.cols - 1
}

// lineFeed moves down a row, scrolling the region at its bottom.
func (s *Screen) lineFeed() {
	switch {
	case s.row == s.bottom:
		s.scrollUp(1)
	case s.row < s.rows-1:
		s.row++
	}
}

func (s *Screen) reverseIndex() {
	s.wrapPending = false
	switch {
	case s.row == s.top:
		s.scrollDown(1)
	case s.row > 0:
		s.row--
	}
}

// scrollUp moves the region's rows up by n, blank rows entering at the
// bottom with the pen's background.
func (s *Screen) scrollUp(n int) {
	n = min(n, s.bottom-s.top+1)
	copy(s.grid[s.top:], s.grid[s.top+n:s.bottom+1])
	for i := s.bottom - n + 1; i <= s.bottom; i++ {
		s.grid[i] = s.blankRow()
	}
}

func (s *Screen) scrollDown(n int) {
	n = min(n, s.bottom-s.top+1)
	copy(s.grid[s.top+n:s.bottom+1], s.grid[s.top:s.bottom+1-n])
	for i := s.top; i < s.top+n; i++ {
		s.grid[i] = s.blankRow()
	}
}

// blank is an erased cell: the pen's background, no other attributes.
func (s *Screen) blank() Cell { return Cell{Width: 1, Rend: Rendition{Bg: s.pen.Bg}} }

func (s *Screen) blankRow() []Cell {
	r := make([]Cell, s.cols)
	for i := range r {
		r[i] = s.blank()
	}
	return r
}

func (s *Screen) erase(row, from, to int) {
	for c := max(from, 0); c < min(to, s.cols); c++ {
		s.clearWide(row, c)
		s.grid[row][c] = s.blank()
	}
}

func (s *Screen) insertBlanks(n int) {
	row := s.grid[s.row]
	n = min(n, s.cols-s.col)
	copy(row[s.col+n:], row[s.col:s.cols-n])
	for c := s.col; c < s.col+n; c++ {
		row[c] = s.blank()
	}
}

func (s *Screen) deleteChars(n int) {
	row := s.grid[s.row]
	n = min(n, s.cols-s.col)
	copy(row[s.col:], row[s.col+n:])
	for c := s.cols - n; c < s.cols; c++ {
		row[c] = s.blank()
	}
}

func (s *Screen) esc(cmd ansi.Cmd) {
	switch cmd.Intermediate() {
	case '(':
		s.g0Special = cmd.Final() == '0'
		return
	case ')':
		s.g1Special = cmd.Final() == '0'
		return
	case 0:
	default:
		return
	}
	switch cmd.Final() {
	case '7':
		s.saveCursor()
	case '8':
		s.restoreCursor()
	case 'D':
		s.lineFeed()
	case 'E':
		s.col = 0
		s.lineFeed()
	case 'M':
		s.reverseIndex()
	case 'H':
		s.tabs[s.col] = true
	case 'c':
		s.reset(s.cols, s.rows)
	}
}

func (s *Screen) saveCursor() {
	s.saved = savedCursor{row: s.row, col: s.col, wrapPending: s.wrapPending, pen: s.pen, origin: s.origin, g0Special: s.g0Special}
}

func (s *Screen) restoreCursor() {
	v := s.saved
	s.row, s.col = min(v.row, s.rows-1), min(v.col, s.cols-1)
	s.wrapPending, s.pen, s.origin, s.g0Special = v.wrapPending, v.pen, v.origin, v.g0Special
}

// count is a CSI count parameter: missing or 0 means 1.
func count(p ansi.Params, i int) int {
	n, _, _ := p.Param(i, 1)
	return max(n, 1)
}

// moveTo puts the cursor at an absolute position, relative to the scroll
// region in origin mode, clamped.
func (s *Screen) moveTo(row, col int) {
	s.wrapPending = false
	lo, hi := 0, s.rows-1
	if s.origin {
		row += s.top
		lo, hi = s.top, s.bottom
	}
	s.row = min(max(row, lo), hi)
	s.col = min(max(col, 0), s.cols-1)
}

func (s *Screen) csi(cmd ansi.Cmd, p ansi.Params) {
	if cmd.Intermediate() != 0 {
		return
	}
	switch cmd.Prefix() {
	case '?':
		switch cmd.Final() {
		case 'h', 'l':
			s.decMode(p, cmd.Final() == 'h')
		}
		return
	case 0:
	default:
		return
	}
	switch cmd.Final() {
	case 'A':
		s.wrapPending = false
		lo := 0
		if s.row >= s.top {
			lo = s.top
		}
		s.row = max(s.row-count(p, 0), lo)
	case 'B', 'e':
		s.wrapPending = false
		hi := s.rows - 1
		if s.row <= s.bottom {
			hi = s.bottom
		}
		s.row = min(s.row+count(p, 0), hi)
	case 'C', 'a':
		s.wrapPending = false
		s.col = min(s.col+count(p, 0), s.cols-1)
	case 'D':
		s.wrapPending = false
		s.col = max(s.col-count(p, 0), 0)
	case 'E':
		s.moveTo(s.row+count(p, 0)-s.originTop(), 0)
	case 'F':
		s.moveTo(s.row-count(p, 0)-s.originTop(), 0)
	case 'G', '`':
		s.wrapPending = false
		s.col = min(count(p, 0)-1, s.cols-1)
	case 'd':
		s.moveTo(count(p, 0)-1, s.col)
	case 'H', 'f':
		s.moveTo(count(p, 0)-1, count(p, 1)-1)
	case 'J':
		s.eraseDisplay(p)
	case 'K':
		s.eraseLine(p)
	case 'X':
		s.wrapPending = false
		s.erase(s.row, s.col, s.col+count(p, 0))
	case '@':
		s.wrapPending = false
		s.insertBlanks(count(p, 0))
	case 'P':
		s.wrapPending = false
		s.deleteChars(count(p, 0))
	case 'L':
		if s.row >= s.top && s.row <= s.bottom {
			top := s.top
			s.top = s.row
			s.scrollDown(count(p, 0))
			s.top = top
			s.col, s.wrapPending = 0, false
		}
	case 'M':
		if s.row >= s.top && s.row <= s.bottom {
			top := s.top
			s.top = s.row
			s.scrollUp(count(p, 0))
			s.top = top
			s.col, s.wrapPending = 0, false
		}
	case 'S':
		s.scrollUp(count(p, 0))
	case 'T':
		s.scrollDown(count(p, 0))
	case 'r':
		top, _, _ := p.Param(0, 1)
		bottom, _, _ := p.Param(1, s.rows)
		top, bottom = max(top, 1), min(max(bottom, 1), s.rows)
		if top < bottom {
			s.top, s.bottom = top-1, bottom-1
			s.moveTo(0, 0)
		}
	case 'm':
		s.sgr(p)
	case 'h', 'l':
		if n, _, _ := p.Param(0, 0); n == modeInsert {
			s.insert = cmd.Final() == 'h'
		}
	case 'g':
		switch n, _, _ := p.Param(0, 0); n {
		case 0:
			s.tabs[s.col] = false
		case 3:
			s.tabs = make([]bool, s.cols)
		}
	case 's':
		s.saveCursor()
	case 'u':
		s.restoreCursor()
	}
}

func (s *Screen) originTop() int {
	if s.origin {
		return s.top
	}
	return 0
}

func (s *Screen) eraseDisplay(p ansi.Params) {
	s.wrapPending = false
	switch n, _, _ := p.Param(0, 0); n {
	case 0:
		s.erase(s.row, s.col, s.cols)
		for r := s.row + 1; r < s.rows; r++ {
			s.erase(r, 0, s.cols)
		}
	case 1:
		for r := 0; r < s.row; r++ {
			s.erase(r, 0, s.cols)
		}
		s.erase(s.row, 0, s.col+1)
	case 2, 3:
		for r := 0; r < s.rows; r++ {
			s.erase(r, 0, s.cols)
		}
	}
}

func (s *Screen) eraseLine(p ansi.Params) {
	s.wrapPending = false
	switch n, _, _ := p.Param(0, 0); n {
	case 0:
		s.erase(s.row, s.col, s.cols)
	case 1:
		s.erase(s.row, 0, s.col+1)
	case 2:
		s.erase(s.row, 0, s.cols)
	}
}

func (s *Screen) decMode(p ansi.Params, set bool) {
	p.ForEach(0, func(_, mode int, _ bool) {
		switch mode {
		case modeOrigin:
			s.origin = set
			s.moveTo(0, 0)
		case modeAutowrap:
			s.noAutowrap = !set
		case modeAltScreen, modeAltScreenClear, modeAltSaveClear:
			if set == s.alt {
				return
			}
			if set && mode == modeAltSaveClear {
				s.saveCursor()
			}
			s.grid, s.other, s.alt = s.other, s.grid, set
			if set && mode != modeAltScreen {
				for r := 0; r < s.rows; r++ {
					s.erase(r, 0, s.cols)
				}
			}
			if !set && mode == modeAltSaveClear {
				s.restoreCursor()
			}
		}
	})
}

func (s *Screen) sgr(p ansi.Params) {
	if len(p) == 0 {
		s.pen = Rendition{}
		return
	}
	for i := 0; i < len(p); i++ {
		n := p[i].Param(0)
		switch {
		case n == sgrReset:
			s.pen = Rendition{}
		case n == sgrBold:
			s.pen.Attrs |= AttrBold
		case n == sgrFaint:
			s.pen.Attrs |= AttrFaint
		case n == sgrItalic:
			s.pen.Attrs |= AttrItalic
		case n == sgrUnderline:
			s.pen.Attrs |= AttrUnderline
		case n == sgrBlink:
			s.pen.Attrs |= AttrBlink
		case n == sgrInverse:
			s.pen.Attrs |= AttrInverse
		case n == sgrInvisible:
			s.pen.Attrs |= AttrInvisible
		case n == sgrStrike:
			s.pen.Attrs |= AttrStrike
		case n == sgrNormalIntensity:
			s.pen.Attrs &^= AttrBold | AttrFaint
		case n == sgrNoItalic:
			s.pen.Attrs &^= AttrItalic
		case n == sgrNoUnderline:
			s.pen.Attrs &^= AttrUnderline
		case n == sgrNoBlink:
			s.pen.Attrs &^= AttrBlink
		case n == sgrNoInverse:
			s.pen.Attrs &^= AttrInverse
		case n == sgrVisible:
			s.pen.Attrs &^= AttrInvisible
		case n == sgrNoStrike:
			s.pen.Attrs &^= AttrStrike
		case n >= sgrFgBase && n < sgrFgBase+8:
			s.pen.Fg = Color{ColorIndexed, uint32(n - sgrFgBase)}
		case n >= sgrFgBright && n < sgrFgBright+8:
			s.pen.Fg = Color{ColorIndexed, uint32(n - sgrFgBright + 8)}
		case n == sgrFgDefault:
			s.pen.Fg = Color{}
		case n >= sgrBgBase && n < sgrBgBase+8:
			s.pen.Bg = Color{ColorIndexed, uint32(n - sgrBgBase)}
		case n >= sgrBgBright && n < sgrBgBright+8:
			s.pen.Bg = Color{ColorIndexed, uint32(n - sgrBgBright + 8)}
		case n == sgrBgDefault:
			s.pen.Bg = Color{}
		case n == sgrFgExt || n == sgrBgExt:
			c, used := extColor(p[i+1:])
			i += used
			if n == sgrFgExt {
				s.pen.Fg = c
			} else {
				s.pen.Bg = c
			}
		}
	}
}

// extColor reads the parameters after 38 or 48: 5;n or 2;r;g;b (colon
// or semicolon separated alike), and how many it used.
func extColor(p ansi.Params) (Color, int) {
	if len(p) == 0 {
		return Color{}, 0
	}
	switch p[0].Param(0) {
	case sgrExtIndexed:
		if len(p) < 2 {
			return Color{}, len(p)
		}
		return Color{ColorIndexed, uint32(p[1].Param(0) & 0xff)}, 2
	case sgrExtRGB:
		if len(p) < 4 {
			return Color{}, len(p)
		}
		r, g, b := p[1].Param(0)&0xff, p[2].Param(0)&0xff, p[3].Param(0)&0xff
		return Color{ColorRGB, uint32(r<<16 | g<<8 | b)}, 4
	}
	return Color{}, 1
}

// SGR is the escape sequence that sets exactly this rendition from any
// prior one.
func (r Rendition) SGR() string {
	var b strings.Builder
	b.WriteString("\x1b[0")
	attrs := []struct {
		a Attr
		n int
	}{{AttrBold, sgrBold}, {AttrFaint, sgrFaint}, {AttrItalic, sgrItalic}, {AttrUnderline, sgrUnderline},
		{AttrBlink, sgrBlink}, {AttrInverse, sgrInverse}, {AttrInvisible, sgrInvisible}, {AttrStrike, sgrStrike}}
	for _, a := range attrs {
		if r.Attrs&a.a != 0 {
			b.WriteByte(';')
			b.WriteString(strconv.Itoa(a.n))
		}
	}
	writeColor(&b, r.Fg, sgrFgBase, sgrFgBright, sgrFgExt)
	writeColor(&b, r.Bg, sgrBgBase, sgrBgBright, sgrBgExt)
	b.WriteByte('m')
	return b.String()
}

func writeColor(b *strings.Builder, c Color, base, bright, ext int) {
	switch c.Kind {
	case ColorIndexed:
		switch {
		case c.Value < 8:
			b.WriteString(";" + strconv.Itoa(base+int(c.Value)))
		case c.Value < 16:
			b.WriteString(";" + strconv.Itoa(bright+int(c.Value)-8))
		default:
			b.WriteString(";" + strconv.Itoa(ext) + ";5;" + strconv.Itoa(int(c.Value)))
		}
	case ColorRGB:
		b.WriteString(";" + strconv.Itoa(ext) + ";2;" + strconv.Itoa(int(c.Value>>16&0xff)) + ";" + strconv.Itoa(int(c.Value>>8&0xff)) + ";" + strconv.Itoa(int(c.Value&0xff)))
	}
}

// ScreenModes is the screen state beyond cells, cursor and pen that decides
// where and how a write lands: the size, which screen is shown, the
// scroll region, the insert, origin and autowrap modes and the character
// sets. The predict package voids its predictions when it changes.
type ScreenModes struct {
	Cols, Rows                     int
	Alt                            bool
	Top, Bottom                    int
	Insert, Origin, NoAutowrap     bool
	G0Special, G1Special, ShiftOut bool
}

// Modes returns the current screen modes.
func (s *Screen) Modes() ScreenModes {
	return ScreenModes{
		Cols: s.cols, Rows: s.rows, Alt: s.alt, Top: s.top, Bottom: s.bottom,
		Insert: s.insert, Origin: s.origin, NoAutowrap: s.noAutowrap,
		G0Special: s.g0Special, G1Special: s.g1Special, ShiftOut: s.shiftOut,
	}
}
