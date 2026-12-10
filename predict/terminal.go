package predict

import (
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/term"
)

// Terminal joins a screen model, an engine and the user's terminal: the
// server's output and the user's input both pass through it, and it draws
// the predictions shown over the real terminal. It is safe for concurrent
// use by an input and an output goroutine.
type Terminal struct {
	mu     sync.Mutex
	out    io.Writer
	screen *term.Screen
	engine *Engine
	rtt    *RTT
	mode   Mode

	drawn       map[[2]int]bool // cells overwritten on the real terminal
	cursorDrawn bool            // the real cursor is not the model's
}

// NewTerminal writes to out, a terminal of cols by rows.
func NewTerminal(out io.Writer, cols, rows int, mode Mode) *Terminal {
	return &Terminal{out: out, screen: term.NewScreen(cols, rows), engine: NewEngine(mode), rtt: NewRTT(), mode: mode, drawn: map[[2]int]bool{}}
}

// Engine is the terminal's engine (tests set its clock).
func (t *Terminal) Engine() *Engine { return t.engine }

// Output writes the server's output to the terminal, ack being the
// echo_ack the reader passed with it (0 for none).
func (t *Terminal) Output(p []byte, ack uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mode == Never {
		_, err := t.out.Write(p)
		return err
	}
	var b strings.Builder
	t.undraw(&b)
	b.Write(p)
	modes := t.screen.Modes()
	t.screen.Write(p)
	if t.screen.Modes() != modes {
		// undraw restores cells, cursor and pen, which is all a
		// prediction changes; it is only right in the modes the
		// predictions were drawn in, and they were made for that
		// screen. Rather than put back the alternate screen, scroll
		// region, autowrap, insert and charset state, a change of any
		// of them drops the predictions, as mosh drops its overlays on
		// an incorrect prediction and makes keys that may change the
		// echo state tentative (research/04 part 1).
		t.engine.Reset()
	}
	if ack > 0 {
		t.engine.SetLateAck(ack)
	}
	t.engine.Cull(t.screen)
	t.draw(&b)
	_, err := io.WriteString(t.out, b.String())
	return err
}

// Input predicts the user's bytes before they are sent and draws what
// is shown.
func (t *Terminal) Input(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mode == Never {
		return nil
	}
	t.engine.Input(p, t.screen)
	return t.redraw()
}

// RTTSample folds a measured round trip into the engine's triggers.
func (t *Terminal) RTTSample(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sampleLocked(d)
}

func (t *Terminal) sampleLocked(d time.Duration) {
	t.rtt.Sample(d)
	t.engine.SetSendInterval(SendInterval(t.rtt.SRTT()))
}

// Tick re-checks pending predictions (the glitch triggers) and redraws.
func (t *Terminal) Tick() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mode == Never || !t.engine.Active() {
		return nil
	}
	t.engine.Cull(t.screen)
	return t.redraw()
}

// Resize follows a window size change.
func (t *Terminal) Resize(cols, rows int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mode == Never {
		return nil
	}
	// The real terminal has already resized: restore the drawn cells
	// that are still on it at the new size (an absolute move to one past
	// the edge would land on the edge), and drop the predictions, which
	// were made for the old geometry.
	var b strings.Builder
	t.screen.Resize(cols, rows)
	t.undraw(&b)
	t.engine.Reset()
	_, err := io.WriteString(t.out, b.String())
	return err
}

// Restore puts back what predictions overwrote, for the end of a session.
func (t *Terminal) Restore() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	t.undraw(&b)
	t.mode = Never // nothing more is drawn
	_, err := io.WriteString(t.out, b.String())
	return err
}

func (t *Terminal) redraw() error {
	var b strings.Builder
	t.undraw(&b)
	t.draw(&b)
	if b.Len() == 0 {
		return nil
	}
	_, err := io.WriteString(t.out, b.String())
	return err
}

// cup moves the real cursor (0-based).
func cup(b *strings.Builder, row, col int) {
	b.WriteString("\x1b[" + strconv.Itoa(row+1) + ";" + strconv.Itoa(col+1) + "H")
}

func writeCell(b *strings.Builder, c term.Cell) {
	b.WriteString(c.Rend.SGR())
	if c.Content == "" {
		b.WriteByte(' ')
	} else {
		b.WriteString(c.Content)
	}
}

// undraw restores every drawn cell from the model, then the model's
// cursor (with its pending wrap) and pen.
func (t *Terminal) undraw(b *strings.Builder) {
	if len(t.drawn) == 0 && !t.cursorDrawn {
		return
	}
	cols, rows := t.screen.Size()
	for pos := range t.drawn {
		row, col := pos[0], pos[1]
		if row >= rows || col >= cols {
			continue // gone with a resize
		}
		c := t.screen.Cell(row, col)
		if c.Width == 0 && col > 0 {
			col--
			c = t.screen.Cell(row, col)
		}
		cup(b, row, col)
		writeCell(b, c)
	}
	clear(t.drawn)
	t.cursorDrawn = false
	row, col := t.screen.Cursor()
	if t.screen.WrapPending() {
		// Printing in the last column leaves the wrap pending again;
		// when that column is a wide character's right half, the whole
		// character is printed, from the column before.
		last := cols - 1
		if t.screen.Cell(row, last).Width == 0 && last > 0 {
			last--
		}
		cup(b, row, last)
		writeCell(b, t.screen.Cell(row, last))
	} else {
		cup(b, row, col)
	}
	b.WriteString(t.screen.Pen().SGR())
}

// draw draws the shown predictions and puts the cursor where predicted.
func (t *Terminal) draw(b *strings.Builder) {
	if !t.screen.PlainPrinting() {
		return
	}
	cells, row, col, moved := t.engine.Overlay(t.screen)
	if len(cells) == 0 && !moved {
		return
	}
	cols, _ := t.screen.Size()
	for _, s := range cells {
		// A wide character's right half is drawn by its left half (a
		// blank written there would break it), and a wide character
		// that does not fit before the edge is not drawn; both cells a
		// wide character covers are restored by undraw.
		t.drawn[[2]int{s.Row, s.Col}] = true
		switch {
		case s.Cell.Width == 0:
			continue
		case s.Cell.Width == wideWidth:
			if s.Col+1 >= cols {
				continue
			}
			t.drawn[[2]int{s.Row, s.Col + 1}] = true
		}
		cup(b, s.Row, s.Col)
		writeCell(b, s.Cell)
	}
	if !moved {
		row, col = t.screen.Cursor()
	}
	cup(b, row, col)
	b.WriteString(t.screen.Pen().SGR())
	t.cursorDrawn = true
}
