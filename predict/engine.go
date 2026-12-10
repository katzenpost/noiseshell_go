package predict

import (
	"math"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/katzenpost/noiseshell_go/term"
)

// validity is a prediction's state once checked against the screen.
type validity uint8

const (
	pending validity = iota
	correct
	correctNoCredit
	incorrectOrExpired
	inactive
)

// never is the expiration of a prediction not in force.
const never = math.MaxUint64

// overlay is mosh's ConditionalOverlay: a prediction that holds once the
// server has acknowledged input up to expirationFrame, and that is shown
// only once its epoch is confirmed.
type overlay struct {
	expirationFrame     uint64
	col                 int
	active              bool
	tentativeUntilEpoch int64
	predictionTime      time.Time
}

func (o *overlay) tentative(confirmedEpoch int64) bool { return o.tentativeUntilEpoch > confirmedEpoch }

func (o *overlay) expire(frame uint64, now time.Time) {
	o.expirationFrame, o.predictionTime = frame, now
}

func (o *overlay) reset() {
	o.expirationFrame, o.tentativeUntilEpoch, o.active = never, -1, false
}

// cursorMove is mosh's ConditionalCursorMove.
type cursorMove struct {
	overlay
	row int
}

func newCursorMove(frame uint64, row, col int, epoch int64) cursorMove {
	return cursorMove{overlay: overlay{expirationFrame: frame, col: col, active: true, tentativeUntilEpoch: epoch}, row: row}
}

func (c *cursorMove) validity(s *term.Screen, lateAck uint64) validity {
	if !c.active {
		return inactive
	}
	cols, rows := s.Size()
	if c.row >= rows || c.col >= cols {
		return incorrectOrExpired
	}
	if lateAck >= c.expirationFrame {
		if r, col := s.Cursor(); r == c.row && col == c.col {
			return correct
		}
		return incorrectOrExpired
	}
	return pending
}

// cell is mosh's ConditionalOverlayCell.
type cell struct {
	overlay
	replacement term.Cell
	unknown     bool
	original    []term.Cell
}

func (c *cell) reset() {
	c.unknown = false
	c.original = nil
	c.overlay.reset()
}

// resetWithOrig keeps the replaced prediction among the original
// contents, so a later confirmation of what was already predicted
// earns no credit.
func (c *cell) resetWithOrig() {
	if !c.active || c.unknown {
		c.reset()
		return
	}
	c.original = append(c.original, c.replacement)
	c.overlay.reset()
}

func (c *cell) validity(s *term.Screen, row int, lateAck uint64) validity {
	if !c.active {
		return inactive
	}
	cols, rows := s.Size()
	if row >= rows || c.col >= cols {
		return incorrectOrExpired
	}
	if lateAck < c.expirationFrame {
		return pending
	}
	if c.unknown {
		return correctNoCredit
	}
	if c.replacement.Blank() {
		// Too easy for this to trigger falsely.
		return correctNoCredit
	}
	if s.Cell(row, c.col).ContentsMatch(c.replacement) {
		for _, o := range c.original {
			if o.ContentsMatch(c.replacement) {
				return correctNoCredit
			}
		}
		return correct
	}
	return incorrectOrExpired
}

// overlayRow is mosh's ConditionalOverlayRow.
type overlayRow struct {
	row   int
	cells []cell
}

func newRow(row, cols int) *overlayRow {
	r := &overlayRow{row: row, cells: make([]cell, cols)}
	for i := range r.cells {
		r.cells[i].col = i
		r.cells[i].reset()
	}
	return r
}

// Engine is mosh's PredictionEngine (terminaloverlay.cc) over a byte
// stream: frames are input byte offsets. Sent is the number of input
// bytes written to the channel, LateAck the server's newest echo_ack.
// It is not safe for concurrent use.
type Engine struct {
	mode     Mode
	parser   *ansi.Parser
	lastByte byte
	screen   *term.Screen // the screen the current byte is predicted on

	rows    []*overlayRow
	cursors []cursorMove

	sent, lateAck uint64

	predictionEpoch, confirmedEpoch int64

	flagging, srttTrigger bool
	glitchTrigger         int
	lastQuickConfirmation time.Time
	sendInterval          time.Duration
	lastCols, lastRows    int

	// Now is the clock; tests replace it.
	Now func() time.Time
}

// NewEngine returns an engine in the given mode. The send interval starts
// at mosh's initial one (InitialSRTT), so adaptive mode shows predictions
// until the round trip is known to be short.
func NewEngine(mode Mode) *Engine {
	e := &Engine{mode: mode, predictionEpoch: 1, sendInterval: SendInterval(InitialSRTT), Now: time.Now}
	e.parser = ansi.NewParser()
	e.parser.SetHandler(ansi.Handler{
		Print:     e.print,
		Execute:   e.execute,
		HandleCsi: e.csi,
		HandleEsc: func(ansi.Cmd) { e.becomeTentative() },
	})
	return e
}

// SetSendInterval is mosh's set_send_interval: the interval derived from
// the smoothed round trip (SendInterval), which drives the triggers.
func (e *Engine) SetSendInterval(d time.Duration) { e.sendInterval = d }

// SetLateAck records the server's echo_ack.
func (e *Engine) SetLateAck(n uint64) { e.lateAck = max(e.lateAck, n) }

// Sent is the input bytes accounted so far.
func (e *Engine) Sent() uint64 { return e.sent }

// Input runs mosh's prediction over bytes the user typed, read in one
// chunk, before they are sent. A chunk over PasteThreshold is a paste
// (mosh 1.4): it resets the predictions and predicts nothing.
func (e *Engine) Input(p []byte, s *term.Screen) {
	if len(p) > PasteThreshold && e.mode != Never {
		e.reset()
		e.sent += uint64(len(p))
		return
	}
	for _, b := range p {
		e.newUserByte(b, s)
		e.sent++
	}
}

func (e *Engine) cursor() *cursorMove { return &e.cursors[len(e.cursors)-1] }

func (e *Engine) becomeTentative() {
	if e.mode != Experimental {
		e.predictionEpoch++
	}
}

func (e *Engine) reset() {
	e.cursors, e.rows = nil, nil
	e.becomeTentative()
}

func (e *Engine) initCursor(s *term.Screen) {
	if len(e.cursors) == 0 {
		r, c := s.Cursor()
		e.cursors = append(e.cursors, newCursorMove(e.sent+1, r, c, e.predictionEpoch))
	} else if e.cursor().tentativeUntilEpoch != e.predictionEpoch {
		cur := e.cursor()
		e.cursors = append(e.cursors, newCursorMove(e.sent+1, cur.row, cur.col, e.predictionEpoch))
	}
}

func (e *Engine) row(r, cols int) *overlayRow {
	for _, or := range e.rows {
		if or.row == r {
			return or
		}
	}
	or := newRow(r, cols)
	e.rows = append(e.rows, or)
	return or
}

func (e *Engine) newUserByte(b byte, s *term.Screen) {
	switch e.mode {
	case Never:
		return
	case Experimental:
		e.predictionEpoch = e.confirmedEpoch
	}
	e.cull(s)
	// Application-mode cursor keys (ESC O C) are the ANSI ones.
	if e.lastByte == ansi.ESC && b == 'O' {
		b = '['
	}
	e.lastByte = b
	e.screen = s
	e.parser.Advance(b)
	e.screen = nil
}

func (e *Engine) execute(b byte) {
	switch b {
	case ansi.DEL:
		e.backspace()
	case ansi.CR:
		e.becomeTentative()
		e.newlineCarriageReturn()
	default:
		e.becomeTentative()
	}
}

func (e *Engine) csi(cmd ansi.Cmd, _ ansi.Params) {
	s := e.screen
	cols, _ := s.Size()
	now := e.Now()
	switch {
	case cmd.Final() == 'C' && cmd.Prefix() == 0 && cmd.Intermediate() == 0:
		e.initCursor(s)
		if e.cursor().col < cols-1 {
			e.cursor().col++
			e.cursor().expire(e.sent+1, now)
		}
	case cmd.Final() == 'D' && cmd.Prefix() == 0 && cmd.Intermediate() == 0:
		e.initCursor(s)
		if e.cursor().col > 0 {
			e.cursor().col--
			e.cursor().expire(e.sent+1, now)
		}
	default:
		e.becomeTentative()
	}
}

func (e *Engine) backspace() {
	s := e.screen
	e.initCursor(s)
	cols, _ := s.Size()
	now := e.Now()
	cur := e.cursor()
	r := e.row(cur.row, cols)
	if cur.col == 0 {
		return
	}
	cur.col--
	cur.expire(e.sent+1, now)
	for i := cur.col; i < cols; i++ {
		c := &r.cells[i]
		c.resetWithOrig()
		c.active = true
		c.tentativeUntilEpoch = e.predictionEpoch
		c.expire(e.sent+1, now)
		c.original = append(c.original, s.Cell(cur.row, i))
		if i+2 < cols {
			next := &r.cells[i+1]
			switch {
			case next.active && next.unknown:
				c.unknown = true
			case next.active:
				c.unknown, c.replacement = false, next.replacement
			default:
				c.unknown, c.replacement = false, s.Cell(cur.row, i+1)
			}
		} else {
			c.unknown = true
		}
	}
}

func (e *Engine) print(ch rune) {
	s := e.screen
	e.initCursor(s)
	if ch < ' ' || term.RuneWidth(ch) != 1 {
		// Unknown print: wide characters are not predicted.
		e.becomeTentative()
		return
	}
	cols, _ := s.Size()
	now := e.Now()
	cur := e.cursor()
	r := e.row(cur.row, cols)
	if cur.col+1 >= cols {
		// The last column is tricky: emacs shows a wrap character, a
		// shell just puts the character there.
		e.becomeTentative()
	}
	// The insert.
	for i := cols - 1; i > cur.col; i-- {
		c := &r.cells[i]
		c.resetWithOrig()
		c.active = true
		c.tentativeUntilEpoch = e.predictionEpoch
		c.expire(e.sent+1, now)
		c.original = append(c.original, s.Cell(cur.row, i))
		prev := &r.cells[i-1]
		switch {
		case i == cols-1:
			c.unknown = true
		case prev.active && prev.unknown:
			c.unknown = true
		case prev.active:
			c.unknown, c.replacement = false, prev.replacement
		default:
			c.unknown, c.replacement = false, s.Cell(cur.row, i-1)
		}
	}
	c := &r.cells[cur.col]
	c.resetWithOrig()
	c.active = true
	c.tentativeUntilEpoch = e.predictionEpoch
	c.expire(e.sent+1, now)
	rend := s.Pen()
	// Heuristic: match the renditions of the character to the left.
	if cur.col > 0 {
		if prev := &r.cells[cur.col-1]; prev.active && !prev.unknown {
			rend = prev.replacement.Rend
		} else {
			rend = s.Cell(cur.row, cur.col-1).Rend
		}
	}
	c.replacement = term.Cell{Content: string(ch), Width: 1, Rend: rend}
	c.original = append(c.original, s.Cell(cur.row, cur.col))
	cur.expire(e.sent+1, now)
	if cur.col < cols-1 {
		cur.col++
		return
	}
	e.becomeTentative()
	e.newlineCarriageReturn()
}

func (e *Engine) newlineCarriageReturn() {
	s := e.screen
	now := e.Now()
	e.initCursor(s)
	cols, rows := s.Size()
	cur := e.cursor()
	cur.col = 0
	if cur.row < rows-1 {
		cur.row++
		return
	}
	// Scrolling is not predicted until cell predictions are versioned.
	for _, r := range e.rows {
		r.row--
		for i := range r.cells {
			if c := &r.cells[i]; c.active {
				c.tentativeUntilEpoch = e.predictionEpoch
				c.expire(e.sent+1, now)
			}
		}
	}
	// A blank prediction for the last row.
	r := e.row(cur.row, cols)
	for i := range r.cells {
		c := &r.cells[i]
		c.active = true
		c.tentativeUntilEpoch = e.predictionEpoch
		c.expire(e.sent+1, now)
		c.replacement = term.Cell{Width: 1}
	}
}

// Active reports whether any prediction is outstanding.
func (e *Engine) Active() bool {
	for i := range e.cursors {
		if e.cursors[i].active {
			return true
		}
	}
	for _, r := range e.rows {
		for i := range r.cells {
			if r.cells[i].active {
				return true
			}
		}
	}
	return false
}

func (e *Engine) killEpoch(epoch int64, s *term.Screen) {
	kept := e.cursors[:0]
	for _, c := range e.cursors {
		if !c.tentative(epoch - 1) {
			kept = append(kept, c)
		}
	}
	r, c := s.Cursor()
	e.cursors = append(kept, newCursorMove(e.sent+1, r, c, e.predictionEpoch))
	for _, row := range e.rows {
		for i := range row.cells {
			if row.cells[i].tentative(epoch - 1) {
				row.cells[i].reset()
			}
		}
	}
	e.becomeTentative()
}

// Cull is mosh's cull: it checks the predictions against the screen after
// output or an echo_ack, confirms or kills epochs, and updates the
// triggers.
func (e *Engine) Cull(s *term.Screen) { e.cull(s) }

func (e *Engine) cull(s *term.Screen) {
	if e.mode == Never {
		return
	}
	cols, rows := s.Size()
	if cols != e.lastCols || rows != e.lastRows {
		e.lastCols, e.lastRows = cols, rows
		e.reset()
	}
	// The SRTT trigger, with hysteresis; it turns off only while no
	// prediction is shown.
	if e.sendInterval > SRTTTriggerHigh {
		e.srttTrigger = true
	} else if e.srttTrigger && e.sendInterval <= SRTTTriggerLow && !e.Active() {
		e.srttTrigger = false
	}
	// Underlining, with hysteresis.
	if e.sendInterval > FlagTriggerHigh {
		e.flagging = true
	} else if e.sendInterval <= FlagTriggerLow {
		e.flagging = false
	}
	// Really big glitches also underline.
	if e.glitchTrigger > GlitchRepairCount {
		e.flagging = true
	}
	now := e.Now()
	kept := e.rows[:0]
	for _, r := range e.rows {
		if r.row < 0 || r.row >= rows {
			continue
		}
		kept = append(kept, r)
	}
	e.rows = kept
	for _, r := range e.rows {
		for j := range r.cells {
			c := &r.cells[j]
			switch c.validity(s, r.row, e.lateAck) {
			case incorrectOrExpired:
				if c.tentative(e.confirmedEpoch) {
					e.killEpoch(c.tentativeUntilEpoch, s)
				} else if e.mode == Experimental {
					c.reset()
				} else {
					e.reset()
					return
				}
			case correct:
				if c.tentativeUntilEpoch > e.confirmedEpoch {
					e.confirmedEpoch = c.tentativeUntilEpoch
				}
				// Quick confirmations slowly take the glitch trigger away.
				if now.Sub(c.predictionTime) < GlitchThreshold && e.glitchTrigger > 0 && now.Sub(e.lastQuickConfirmation) >= GlitchRepairMinInterval {
					e.glitchTrigger--
					e.lastQuickConfirmation = now
				}
				// Match the rest of the row to the actual renditions.
				actual := s.Cell(r.row, c.col).Rend
				for k := j; k < len(r.cells); k++ {
					r.cells[k].replacement.Rend = actual
				}
				c.reset()
			case correctNoCredit:
				c.reset()
			case pending:
				// A prediction long unconfirmed shows predictions even
				// when the round trip is short.
				switch age := now.Sub(c.predictionTime); {
				case age >= GlitchFlagThreshold:
					e.glitchTrigger = GlitchRepairCount * 2 // display and underline
				case age >= GlitchThreshold && e.glitchTrigger < GlitchRepairCount:
					e.glitchTrigger = GlitchRepairCount // just display
				}
			}
		}
	}
	if len(e.cursors) > 0 && e.cursor().validity(s, e.lateAck) == incorrectOrExpired {
		if e.mode == Experimental {
			e.cursors = nil
		} else {
			e.reset()
			return
		}
	}
	kc := e.cursors[:0]
	for _, c := range e.cursors {
		if c.validity(s, e.lateAck) == pending {
			kc = append(kc, c)
		}
	}
	e.cursors = kc
}

// Shown is one predicted cell to draw.
type Shown struct {
	Row, Col int
	Cell     term.Cell
}

// Overlay is mosh's apply: the cells to draw over the screen and where
// the cursor goes, or nothing when predictions are not shown now.
func (e *Engine) Overlay(s *term.Screen) (cells []Shown, row, col int, moved bool) {
	if e.mode == Never || !(e.srttTrigger || e.glitchTrigger > 0 || e.mode == Always || e.mode == Experimental) {
		return nil, 0, 0, false
	}
	for i := range e.cursors {
		if c := &e.cursors[i]; c.active && !c.tentative(e.confirmedEpoch) {
			row, col, moved = c.row, c.col, true
		}
	}
	cols, rows := s.Size()
	for _, r := range e.rows {
		for i := range r.cells {
			c := &r.cells[i]
			if !c.active || r.row >= rows || c.col >= cols || r.row < 0 || c.tentative(e.confirmedEpoch) {
				continue
			}
			actual := s.Cell(r.row, c.col)
			flag := e.flagging && !(c.replacement.Blank() && actual.Blank())
			if c.unknown {
				if flag && c.col != cols-1 {
					actual.Rend.Attrs |= term.AttrUnderline
					cells = append(cells, Shown{r.row, c.col, actual})
				}
				continue
			}
			if actual != c.replacement {
				rep := c.replacement
				if flag {
					rep.Rend.Attrs |= term.AttrUnderline
				}
				cells = append(cells, Shown{r.row, c.col, rep})
			}
		}
	}
	return cells, row, col, moved
}

// Reset drops every prediction and starts a tentative epoch: what was
// predicted was predicted on a screen that has changed under it (the
// alternate screen, a scroll region, the character sets, the size).
func (e *Engine) Reset() { e.reset() }
