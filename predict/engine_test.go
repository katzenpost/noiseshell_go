package predict

import (
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/term"
)

// fixture is a screen showing a prompt and an engine on a fake clock.
type fixture struct {
	t   *testing.T
	s   *term.Screen
	e   *Engine
	now time.Time
}

func newFixture(t *testing.T, mode Mode, interval time.Duration) *fixture {
	f := &fixture{t: t, s: term.NewScreen(20, 5), e: NewEngine(mode), now: time.Unix(1000, 0)}
	f.e.Now = func() time.Time { return f.now }
	f.e.SetSendInterval(interval)
	f.s.Write([]byte("$ "))
	return f
}

func (f *fixture) advance(d time.Duration) { f.now = f.now.Add(d) }

// typed is the user typing p.
func (f *fixture) typed(p string) { f.e.Input([]byte(p), f.s) }

// echoed is the server's output p and its echo_ack for everything typed.
func (f *fixture) echoed(p string) {
	f.s.Write([]byte(p))
	f.e.SetLateAck(f.e.Sent())
	f.e.Cull(f.s)
}

// shown renders the overlay's cells on row 0 as a string ("." for none).
func (f *fixture) shown() string {
	cells, _, _, _ := f.e.Overlay(f.s)
	b := []byte(strings.Repeat(".", 20))
	for _, c := range cells {
		if c.Row == 0 && c.Cell.Content != "" {
			b[c.Col] = c.Cell.Content[0]
		}
	}
	return strings.TrimRight(string(b), ".")
}

func (f *fixture) underlined() bool {
	cells, _, _, _ := f.e.Overlay(f.s)
	for _, c := range cells {
		if c.Cell.Rend.Attrs&term.AttrUnderline != 0 {
			return true
		}
	}
	return false
}

// The first epoch is tentative: nothing is shown until a prediction in
// it is confirmed, then the next keystrokes show at once.
func TestTentativeEpochThenConfirmed(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("l")
	if got := f.shown(); got != "" {
		t.Fatalf("tentative prediction shown: %q", got)
	}
	f.advance(100 * time.Millisecond)
	f.echoed("l")
	f.typed("s")
	if got := f.shown(); got != "...s" {
		t.Fatalf("confirmed epoch: shown %q", got)
	}
	if _, row, col, moved := f.e.Overlay(f.s); !moved || row != 0 || col != 4 {
		t.Fatalf("cursor %d,%d moved %v", row, col, moved)
	}
	// The server's echo confirms it and the overlay empties.
	f.echoed("s")
	if got := f.shown(); got != "" || f.e.Active() {
		t.Fatalf("after echo: %q active %v", got, f.e.Active())
	}
}

// A keystroke the server does not echo (a password) kills its tentative
// epoch without anything having been shown.
func TestIncorrectTentativeKillsEpoch(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("x")
	f.echoed("") // acknowledged, no echo
	if f.shown() != "" {
		t.Fatal("shown")
	}
	for _, r := range f.e.rows {
		for _, c := range r.cells {
			if c.active && c.replacement.Content == "x" {
				t.Fatal("the killed prediction survived")
			}
		}
	}
	if f.e.confirmedEpoch != 0 {
		t.Fatalf("confirmed epoch %d", f.e.confirmedEpoch)
	}
}

// A shown prediction the server contradicts resets every prediction.
func TestIncorrectShownResets(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("a")
	f.echoed("a")
	f.typed("bc")
	if got := f.shown(); got != "...bc" {
		t.Fatalf("%q", got)
	}
	f.echoed("X") // the application drew something else
	if f.e.Active() || f.shown() != "" {
		t.Fatalf("not reset: %q", f.shown())
	}
	// The next keystroke starts a new tentative epoch.
	f.typed("d")
	if f.shown() != "" {
		t.Fatal("prediction after a reset shown before confirmation")
	}
}

// Adaptive mode: a short round trip shows nothing; a prediction pending
// past GlitchThreshold shows predictions anyway, past GlitchFlagThreshold
// underlined; quick confirmations repair the glitch.
func TestAdaptiveTriggers(t *testing.T) {
	f := newFixture(t, Adaptive, SendIntervalMin)
	f.typed("a")
	f.echoed("a")
	f.typed("b")
	if got := f.shown(); got != "" {
		t.Fatalf("shown on a fast link: %q", got)
	}
	f.advance(GlitchThreshold)
	f.e.Cull(f.s)
	if got := f.shown(); got != "...b" || f.underlined() {
		t.Fatalf("glitch: %q underlined %v", got, f.underlined())
	}
	f.advance(GlitchFlagThreshold)
	f.e.Cull(f.s)
	f.e.Cull(f.s) // the flag follows the trigger on the next cull
	if !f.underlined() {
		t.Fatal("long glitch not underlined")
	}
	f.echoed("b")
	for i := 0; f.e.glitchTrigger > 0; i++ {
		if i > 2*GlitchRepairCount {
			t.Fatalf("glitch trigger stuck at %d", f.e.glitchTrigger)
		}
		f.advance(GlitchRepairMinInterval)
		f.typed("c")
		f.advance(time.Millisecond)
		f.echoed("c")
	}
	f.typed("d")
	if got := f.shown(); got != "" {
		t.Fatalf("shown after the glitch was repaired: %q", got)
	}
}

// Adaptive mode on a slow link shows confirmed predictions, underlined
// above the flag threshold; the triggers have hysteresis.
func TestAdaptiveSlowLink(t *testing.T) {
	f := newFixture(t, Adaptive, FlagTriggerHigh+time.Millisecond)
	f.typed("a")
	f.echoed("a")
	f.typed("b")
	if got := f.shown(); got != "...b" || !f.underlined() {
		t.Fatalf("%q underlined %v", got, f.underlined())
	}
	// Between the flag marks nothing changes...
	f.e.SetSendInterval((FlagTriggerLow + FlagTriggerHigh) / 2)
	f.e.Cull(f.s)
	if got := f.shown(); got != "...b" || !f.underlined() {
		t.Fatalf("hysteresis: %q underlined %v", got, f.underlined())
	}
	// ...and the display trigger stays on while predictions are shown.
	f.e.SetSendInterval(SRTTTriggerLow)
	f.e.Cull(f.s)
	if got := f.shown(); got != "...b" || f.underlined() {
		t.Fatalf("low: %q underlined %v", got, f.underlined())
	}
	f.echoed("b")
	f.typed("c")
	if got := f.shown(); got != "" {
		t.Fatalf("trigger never turned off: %q", got)
	}
}

func TestBackspaceAndArrows(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("a")
	f.echoed("a")
	f.typed("bc\x7f")
	if got := f.shown(); got != "...b" {
		t.Fatalf("%q", got)
	}
	if _, _, col, _ := f.e.Overlay(f.s); col != 4 {
		t.Fatalf("cursor col %d", col)
	}
	f.typed("\x1b[D\x1bOD")
	if _, _, col, _ := f.e.Overlay(f.s); col != 2 {
		t.Fatalf("after two left arrows: col %d", col)
	}
	f.typed("\x1b[C")
	if _, _, col, _ := f.e.Overlay(f.s); col != 3 {
		t.Fatalf("after a right arrow: col %d", col)
	}
}

// Control keys and other escape sequences make the epoch tentative.
func TestControlKeysTentative(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("a")
	f.echoed("a")
	f.typed("\x1b[A") // up arrow: history recall
	f.typed("z")
	if got := f.shown(); got != "" {
		t.Fatalf("prediction after up arrow shown: %q", got)
	}
}

func TestPasteNotPredicted(t *testing.T) {
	f := newFixture(t, Always, SendIntervalMax)
	f.typed("a")
	f.echoed("a")
	f.typed(strings.Repeat("p", PasteThreshold+1))
	if f.e.Active() || f.e.Sent() != PasteThreshold+2 {
		t.Fatalf("paste predicted (active %v), sent %d", f.e.Active(), f.e.Sent())
	}
}

func TestNeverAndExperimental(t *testing.T) {
	f := newFixture(t, Never, SendIntervalMax)
	f.typed("abc")
	if f.e.Active() || f.shown() != "" || f.e.Sent() != 3 {
		t.Fatal("never predicted")
	}
	f = newFixture(t, Experimental, SendIntervalMax)
	f.typed("ab")
	if got := f.shown(); got != "..ab" {
		t.Fatalf("experimental: %q", got)
	}
	f.echoed("aX")
	// Only the wrong cell goes.
	if got := f.shown(); got != "" {
		t.Fatalf("after the error: %q", got)
	}
}

func TestParseModeAndSendInterval(t *testing.T) {
	for _, m := range []Mode{Adaptive, Always, Never, Experimental} {
		got, err := ParseMode(m.String())
		if err != nil || got != m {
			t.Fatalf("%v: %v %v", m, got, err)
		}
	}
	if _, err := ParseMode("sometimes"); err == nil {
		t.Fatal("bad mode accepted")
	}
	for _, c := range []struct{ srtt, want time.Duration }{
		{time.Millisecond, SendIntervalMin}, {61 * time.Millisecond, 31 * time.Millisecond}, {InitialSRTT, SendIntervalMax},
	} {
		if got := SendInterval(c.srtt); got != c.want {
			t.Fatalf("SendInterval(%v) = %v, want %v", c.srtt, got, c.want)
		}
	}
	r := NewRTT()
	r.Sample(10 * time.Millisecond)
	r.Sample(10 * time.Millisecond)
	if r.SRTT() != 10*time.Millisecond {
		t.Fatalf("srtt %v", r.SRTT())
	}
}
