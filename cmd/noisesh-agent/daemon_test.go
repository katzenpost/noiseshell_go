package main

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestWriteEnv(t *testing.T) {
	var sh, csh bytes.Buffer
	writeEnv(&sh, shellSh, "/run/user/1/noisesh/agent.sock", 42)
	writeEnv(&csh, shellCsh, "/run/user/1/noisesh/agent.sock", 42)
	wantSh := "NOISESH_AUTH_SOCK=/run/user/1/noisesh/agent.sock; export NOISESH_AUTH_SOCK;\n" +
		"NOISESH_AGENT_PID=42; export NOISESH_AGENT_PID;\necho Agent pid 42;\n"
	wantCsh := "setenv NOISESH_AUTH_SOCK /run/user/1/noisesh/agent.sock;\n" +
		"setenv NOISESH_AGENT_PID 42;\necho Agent pid 42;\n"
	if sh.String() != wantSh {
		t.Errorf("sh:\n%s", sh.String())
	}
	if csh.String() != wantCsh {
		t.Errorf("csh:\n%s", csh.String())
	}
}

// TestShQuoteEvals: a socket path with spaces and quotes survives sh's
// eval of the printed commands.
func TestShQuoteEvals(t *testing.T) {
	path := "/tmp/it's a dir/$x/agent.sock"
	var b bytes.Buffer
	writeEnv(&b, shellSh, path, 7)
	out, err := exec.Command("sh", "-c", b.String()+` printf %s "$NOISESH_AUTH_SOCK"`).Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(out), path) {
		t.Fatalf("eval gave %q", out)
	}
}

func TestPickShell(t *testing.T) {
	cases := []struct {
		csh, sh bool
		env     string
		want    shellKind
	}{
		{false, false, "/bin/sh", shellSh},
		{false, false, "/bin/tcsh", shellCsh},
		{false, false, "", shellSh},
		{true, false, "/bin/sh", shellCsh},
		{false, true, "/bin/csh", shellSh},
	}
	for _, c := range cases {
		if got, err := pickShell(c.csh, c.sh, c.env); err != nil || got != c.want {
			t.Errorf("%+v: %v %v", c, got, err)
		}
	}
	if _, err := pickShell(true, true, ""); err == nil {
		t.Error("-c -s accepted")
	}
}
