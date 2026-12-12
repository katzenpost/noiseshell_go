package osc7577

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

const mark = "<R>"

func TestSpliceWaitsForSequenceEnd(t *testing.T) {
	cases := []struct {
		name   string
		before string // written, then Splice
		after  string // written after Splice
		want   string
	}{
		{"ground", "abc", "def", "abc<R>def"},
		{"csi", "\x1b[3", "1mX", "\x1b[31m<R>X"},
		{"csi with intermediate", "\x1b[?25", "h", "\x1b[?25h<R>"},
		{"esc", "\x1b", "7", "\x1b7<R>"},
		{"esc intermediate", "\x1b(", "B", "\x1b(B<R>"},
		{"osc bel", "\x1b]0;tit", "le\a", "\x1b]0;title\a<R>"},
		{"osc st", "\x1b]0;t\x1b", "\\", "\x1b]0;t\x1b\\<R>"},
		{"dcs", "\x1bPq#0", "\x1b\\", "\x1bPq#0\x1b\\<R>"},
		{"utf8", "\xe2\x82", "\xac", "\xe2\x82\xac<R>"},
		{"can aborts", "\x1b[3", "\x18", "\x1b[3\x18<R>"},
	}
	for _, c := range cases {
		var out bytes.Buffer
		s := NewSplicer(&out)
		s.Write([]byte(c.before))
		s.Splice(mark)
		s.Write([]byte(c.after))
		if got := out.String(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSpliceLatestWins(t *testing.T) {
	var out bytes.Buffer
	s := NewSplicer(&out)
	s.Write([]byte("\x1b["))
	s.Splice("old")
	s.Splice("new")
	s.Write([]byte("m"))
	if got := out.String(); got != "\x1b[mnew" {
		t.Fatalf("got %q", got)
	}
}

// TestSpliceConcurrent writes whole sequences from one goroutine and
// splices from another: under -race, and no splice lands inside one.
func TestSpliceConcurrent(t *testing.T) {
	var out bytes.Buffer
	s := NewSplicer(&out)
	const n = 200
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			s.Write([]byte("\x1b[3"))
			s.Write([]byte("1m|"))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			s.Splice(mark)
		}
	}()
	wg.Wait()
	got := strings.ReplaceAll(out.String(), mark, "")
	if got != strings.Repeat("\x1b[31m|", n) {
		t.Fatalf("a splice split a sequence: %q", out.String())
	}
}
