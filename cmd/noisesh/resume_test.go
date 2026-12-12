package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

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

// syncBuffer is a bytes.Buffer the watcher goroutine and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) reports() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.b.String(), ":argv=")
}

func TestResumerReportsAgainOnContinue(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	inv, err := sshcompat.Parse([]string{"host"})
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	r := newResumer(testResumeToken, inv, []string{"host"}, true, &out, quiet)
	w, stop := r.watch(&out)
	defer stop()
	if n := out.reports(); n != 1 {
		t.Fatalf("%d reports at start, want 1", n)
	}
	// Mid-sequence: the report must wait for the sequence to end.
	w.Write([]byte("\x1b[3"))
	if err := syscall.Kill(os.Getpid(), syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(testSignalWait)
	for time.Now().Before(deadline) {
		time.Sleep(testSignalPoll)
		w.Write(nil)
	}
	if n := out.reports(); n != 1 {
		t.Fatalf("report inside a sequence: %d reports", n)
	}
	w.Write([]byte("1m"))
	for end := time.Now().Add(testSignalDeadline); out.reports() < 2 && time.Now().Before(end); {
		time.Sleep(testSignalPoll)
	}
	if n := out.reports(); n != 2 {
		t.Fatalf("%d reports after SIGCONT, want 2", n)
	}
}

const (
	testSignalWait = 200 * time.Millisecond
	testSignalPoll = 10 * time.Millisecond
	// testSignalDeadline bounds the wait for a report after the sequence
	// ends, for a slow signal delivery.
	testSignalDeadline = 5 * time.Second
)
