//go:build pigeonhole

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/transport/pigeonhole"
)

// runPigeonhole runs `noiseshd pigeonhole args...` against config.
func runPigeonhole(t *testing.T, configPath string, args ...string) (stdout string, err error) {
	t.Helper()
	path := configPath
	c := pigeonholeCommand(&path)
	var out, errb bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errb)
	c.SetArgs(args)
	err = c.ExecuteContext(context.Background())
	return out.String(), err
}

// TestIDCommand prints the service id from the key under state_dir,
// generating it once, with no kpclientd; the startup note names the same
// address.
func TestIDCommand(t *testing.T) {
	state := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "noiseshd.toml")
	cfg := fmt.Sprintf("[[listener]]\ntransport = \"pigeonhole\"\nlisten = \"shell\"\nprotocol = \"p\"\ndaemon = \"/nonexistent/kpclientd.sock\"\nstate_dir = %q\n", state)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runPigeonhole(t, cfgPath, "id")
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(out)
	if _, err := pigeonhole.ParseServiceID(addr); err != nil {
		t.Fatalf("stdout %q: %v", out, err)
	}
	if again, err := runPigeonhole(t, cfgPath, "id", "--listener", "shell"); err != nil || strings.TrimSpace(again) != addr {
		t.Fatalf("second run %q %v, first %q", again, err, addr)
	}
	if _, err := os.Stat(filepath.Join(state, "shell", "service.private.pem")); err != nil {
		t.Fatalf("key not under state_dir/shell: %v", err)
	}
	loaded, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if notes := startupNotes(loaded); len(notes) != 1 || !strings.Contains(notes[0], addr) {
		t.Fatalf("notes %q", notes)
	}
	if _, err := runPigeonhole(t, cfgPath, "id", "--listener", "other"); err == nil {
		t.Fatal("unknown listener")
	}
	none := filepath.Join(t.TempDir(), "none.toml")
	if err := os.WriteFile(none, []byte("[[listener]]\ntransport = \"tcp\"\nlisten = \"tcp:127.0.0.1:0\"\nprotocol = \"p\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runPigeonhole(t, none, "id"); err != errNoPigeonholeListener {
		t.Fatalf("no pigeonhole listener: %v", err)
	}
}
