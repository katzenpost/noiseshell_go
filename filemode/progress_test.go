package filemode

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// Progress is called from one goroutine at a time, though tree transfers
// move TreeConcurrency files at once: a callback may count or print
// without its own lock.
func TestProgressCallsAreSerial(t *testing.T) {
	c, _ := pair(t, Options{})
	cx := ctx(t)
	src := filepath.Join(t.TempDir(), "tree")
	const files = 200
	for i := 0; i < files; i++ {
		d := filepath.Join(src, fmt.Sprintf("d%d", i%10))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var inside, overlaps atomic.Int32
	completed := 0
	prog := func(string, int64, int64) {
		if inside.Add(1) > 1 {
			overlaps.Add(1)
		}
		completed++ // unsynchronised on purpose: the race detector checks the contract
		for i := 0; i < 1000; i++ {
			_ = i * i // widen the window for an overlapping call
		}
		inside.Add(-1)
	}
	if err := c.PutTree(cx, src, []string{"tree"}, prog); err != nil {
		t.Fatal(err)
	}
	if err := c.GetTree(cx, []string{"tree"}, filepath.Join(t.TempDir(), "down"), prog); err != nil {
		t.Fatal(err)
	}
	if n := overlaps.Load(); n > 0 {
		t.Fatalf("progress entered concurrently %d times", n)
	}
	if completed < 2*files {
		t.Fatalf("%d progress calls for %d files each way", completed, files)
	}
}
