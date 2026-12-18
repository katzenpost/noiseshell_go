package main

import (
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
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

// Only a session over the tcp transport to a TCP address is told it
// cannot follow a network change; quic roams, and socks and pigeonhole
// connections, and unix sockets, are not the client's to move.
func TestLateNote(t *testing.T) {
	for _, tc := range []struct {
		transport, address string
		want               string
	}{
		{"tcp", "example.org:49361", msgTCPLate},
		{"tcp", "tcp:[2001:db8::1]:49361", msgTCPLate},
		{"tcp", "unix:/run/noiseshd.sock", ""},
		{"", "example.org:49361", ""},
		{"quic", "example.org:49361", ""},
		{"socks", "example.org:49361", ""},
		{"pigeonhole", "pigeonhole:abc", ""},
	} {
		h := config.Host{Transport: tc.transport, Address: tc.address}
		if got := lateNote(h); got != tc.want {
			t.Errorf("transport %q address %q: note %q, want %q", tc.transport, tc.address, got, tc.want)
		}
	}
}
