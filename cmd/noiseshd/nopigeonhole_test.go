//go:build !pigeonhole

package main

import (
	"strings"
	"testing"
)

// TestPigeonholeNotBuilt: a default build names the tag that includes the
// transport.
func TestPigeonholeNotBuilt(t *testing.T) {
	path := ""
	c := pigeonholeCommand(&path)
	c.SetArgs([]string{"voucher", "new", "--name", "alice"})
	err := c.Execute()
	if err == nil || !strings.Contains(err.Error(), "-tags pigeonhole") {
		t.Fatalf("got %v", err)
	}
	if startupNotes(nil) != nil {
		t.Fatal("notes without the transport")
	}
}
