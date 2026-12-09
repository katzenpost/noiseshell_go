package main

import (
	"testing"

	"github.com/katzenpost/noiseshell_go/sshcompat"
)

func TestWantTTY(t *testing.T) {
	parse := func(args ...string) *sshcompat.Invocation {
		inv, err := sshcompat.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	for _, c := range []struct {
		args  []string
		tty   bool
		want  bool
		label string
	}{
		{[]string{"h"}, true, true, "shell on a terminal"},
		{[]string{"h"}, false, false, "shell on a pipe"},
		{[]string{"h", "ls"}, true, false, "command never allocates"},
		{[]string{"-t", "h", "ls"}, true, true, "-t on a terminal"},
		{[]string{"-t", "h", "ls"}, false, false, "-t on a pipe"},
		{[]string{"-tt", "h", "ls"}, false, true, "-tt forces"},
		{[]string{"-T", "h"}, true, false, "-T on a terminal"},
		{[]string{"-t", "-T", "h"}, true, false, "-T wins"},
	} {
		if got := wantTTY(parse(c.args...), c.tty); got != c.want {
			t.Errorf("%s: got %v", c.label, got)
		}
	}
}
