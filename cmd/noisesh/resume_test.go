package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/osc7577"
	"github.com/katzenpost/noiseshell_go/sshcompat"
)

const testResumeToken = "abcdefghijklmnopqrstuvwxyz"

func TestResumerOnlyForInteractiveShells(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name string
		args []string
		tok  string
		pty  bool
		want bool
	}{
		{"shell", []string{"host"}, testResumeToken, true, true},
		{"no token", []string{"host"}, "", true, false},
		{"no pty", []string{"host"}, testResumeToken, false, false},
		{"remote command", []string{"host", "make", "deploy"}, testResumeToken, true, false},
		{"forward only", []string{"-N", "host"}, testResumeToken, true, false},
		{"passphrase fd", []string{"--passphrase-fd", "3", "host"}, testResumeToken, true, false},
	}
	for _, c := range cases {
		inv, err := sshcompat.Parse(c.args)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := newResumer(c.tok, inv, c.args, c.pty, io.Discard, quiet) != nil; got != c.want {
			t.Errorf("%s: resumer %v, want %v", c.name, got, c.want)
		}
	}
}

func TestResumerReportsAndClears(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	args := []string{"-p", "2222", "user@host"}
	inv, err := sshcompat.Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := newResumer(testResumeToken, inv, args, true, &out, quiet)
	r.report()
	got := out.String()
	exe, _ := os.Executable()
	cwd, _ := os.Getwd()
	// Rebuild the body with the same pid and time to compare argv and cwd.
	_, body, ok := strings.Cut(got, ";")
	if !ok || !strings.HasPrefix(got, "\x1b]7577;") {
		t.Fatalf("report %q", got)
	}
	fields := strings.Split(strings.TrimSuffix(body, "\x1b\\"), ":")
	pid, now := fields[0], fields[1]
	want, err := osc7577.Report(testResumeToken, atoi(t, pid, "pid="), int64(atoi(t, now, "time=")), append([]string{exe}, args...), cwd)
	if err != nil || got != want {
		t.Fatalf("report\n got %q\nwant %q (%v)", got, want, err)
	}
	out.Reset()
	r.clear()
	if !strings.Contains(out.String(), ":clear=1:mac=") {
		t.Fatalf("clear %q", out.String())
	}
	var nilR *resumer
	nilR.report()
	nilR.clear()
}

func atoi(t *testing.T, field, prefix string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimPrefix(field, prefix))
	if err != nil {
		t.Fatalf("field %q: %v", field, err)
	}
	return n
}
