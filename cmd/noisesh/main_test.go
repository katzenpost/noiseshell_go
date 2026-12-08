package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/internal/sshcompat"
)

func TestPrintConfigExitsZero(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-G", "-p", "2222", "-o", "SendEnv=GIT_PROTOCOL", "user@host"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	for _, want := range []string{"user user\n", "hostname host\n", "port 2222\n", "sendenv GIT_PROTOCOL\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
	if errb.Len() != 0 {
		t.Errorf("stderr must be empty, got %q", errb.String())
	}
}

func TestConnectNotImplementedExits255(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-l", "user", "host", "rsync", "--server"}, &out, &errb)
	if code != sshcompat.ExitConnectionError {
		t.Fatalf("exit %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout must carry zero bytes, got %q", out.String())
	}
}

func TestUsageErrorExits255(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-p", "99999", "host"}, &out, &errb); code != sshcompat.ExitConnectionError {
		t.Fatalf("exit %d", code)
	}
}

func TestVersionAndCompletion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "noisesh version ") {
		t.Fatalf("exit %d out %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"completion", "bash"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "noisesh") {
		t.Fatalf("exit %d, %q", code, errb.String())
	}
}
