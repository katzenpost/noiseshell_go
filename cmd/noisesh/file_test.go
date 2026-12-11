package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/katzenpost/noiseshell_go/filemode"
)

func TestSplitDestination(t *testing.T) {
	for _, c := range []struct{ in, host, path string }{
		{"srv", "srv", ""},
		{"srv:", "srv", ""},
		{"srv:a/b", "srv", "a/b"},
		{"d@srv:a:b", "d@srv", "a:b"},
		{"d@[::1]:dir", "d@[::1]", "dir"},
		{"[::1]", "[::1]", ""},
		{"user:name@srv:p", "user:name@srv", "p"},
	} {
		h, p := splitDestination(c.in)
		if h != c.host || p != c.path {
			t.Errorf("%q: %q %q", c.in, h, p)
		}
	}
}

func TestParseFile(t *testing.T) {
	fi, err := parseFile([]string{"get", "-r", "-p", "2222", "-q", "d@srv:a/b", "/tmp/x"})
	if err != nil {
		t.Fatal(err)
	}
	if fi.verb != verbGet || !fi.recursive || fi.inv.Port != 2222 || !fi.inv.Quiet || fi.inv.User != "d" || fi.inv.Host != "srv" || !reflect.DeepEqual(fi.remote, []string{"a", "b"}) || fi.local != "/tmp/x" {
		t.Fatalf("%+v %+v", fi, fi.inv)
	}
	fi, err = parseFile([]string{"put", "-i", "key", "local.bin", "srv"})
	if err != nil || fi.local != "local.bin" || len(fi.remote) != 0 || fi.inv.Identities[0] != "key" {
		t.Fatalf("put: %v %+v", err, fi)
	}
	fi, err = parseFile([]string{"ls", "srv"})
	if err != nil || len(fi.remote) != 0 || fi.local != "" {
		t.Fatalf("ls: %v %+v", err, fi)
	}
	fi, err = parseFile([]string{"get", "srv:f"})
	if err != nil || fi.local != localDefault {
		t.Fatalf("get default local: %v %+v", err, fi)
	}
	for _, bad := range [][]string{
		{}, {"cp", "srv:a"}, {"rm", "srv"}, {"stat", "srv:/etc/passwd"}, {"get", "srv:../x"}, {"put", "a"}, {"get", "a", "b", "c"}, {"mkdir", "-p", "srv:d"},
	} {
		if _, err := parseFile(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := parseFile([]string{"stat", "srv:/etc/passwd"}); !errors.Is(err, filemode.ErrPath) {
		t.Fatalf("absolute: %v", err)
	}
}

func TestFileFormatting(t *testing.T) {
	size, mode := uint64(1234), uint32(0o644)
	line := formatEntry("f", &filemode.Attrs{Type: filemode.TypeRegular, Size: &size, Mode: &mode, Mtime: &filemode.Time{Sec: 0}})
	if line[:10] != "-rw-r--r--" || line[len(line)-2:] != " f" {
		t.Fatalf("%q", line)
	}
	if humanSize(1536) != "1.5 KiB" || humanSize(10) != "10 B" {
		t.Fatal(humanSize(1536), humanSize(10))
	}
}

// A hostile server's names, owners and link targets must not reach the
// terminal as control sequences (scp's CVE-2019-6109).
func TestFileOutputEscapesControlCharacters(t *testing.T) {
	const evil = "ok\x1b[2J\x1b]0;pwned\x07\r\x9b"
	size, mode := uint64(1), uint32(0o644)
	owner := evil
	lines := []string{
		formatEntry(evil, &filemode.Attrs{Type: filemode.TypeRegular, Size: &size, Mode: &mode, Owner: &owner, Mtime: &filemode.Time{}}),
		formatAttrs(evil, &filemode.Attrs{Type: filemode.TypeRegular, Owner: &owner}),
		terminalSafe(evil),
	}
	var b strings.Builder
	newProgress(&b)(evil, 0, 0)
	lines = append(lines, b.String())
	for _, l := range lines {
		for _, r := range strings.TrimSuffix(l, "\n") {
			if r == '\n' {
				continue
			}
			if unicode.IsControl(r) {
				t.Fatalf("control character %U in output %q", r, l)
			}
		}
	}
	if got := terminalSafe("plain-name.txt"); got != "plain-name.txt" {
		t.Fatalf("terminalSafe changed a plain name: %q", got)
	}
}
