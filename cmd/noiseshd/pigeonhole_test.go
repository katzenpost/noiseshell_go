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
	"github.com/katzenpost/noiseshell_go/internal/testutil"
	"github.com/katzenpost/noiseshell_go/thinclient/thintest"
	"github.com/katzenpost/noiseshell_go/transport/pigeonhole"
)

// runVoucher runs `noiseshd pigeonhole voucher args...` against config.
func runVoucher(t *testing.T, configPath string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	path := configPath
	c := pigeonholeCommand(&path)
	var out, errb bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errb)
	c.SetArgs(append([]string{"voucher"}, args...))
	err = c.ExecuteContext(context.Background())
	return out.String(), errb.String(), err
}

// TestVoucherCommands mints, lists and revokes through the command line,
// against an in-process fake kpclientd.
func TestVoucherCommands(t *testing.T) {
	d := &thintest.Daemon{}
	if err := d.Listen(testutil.ShortTempDir(t)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	state := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "noiseshd.toml")
	cfg := fmt.Sprintf("[[listener]]\ntransport = \"pigeonhole\"\nlisten = \"shell\"\nprotocol = \"p\"\ndaemon = %q\nstate_dir = %q\n", d.Addr(), state)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errs, err := runVoucher(t, cfgPath, "new", "--name", "alice")
	if err != nil {
		t.Fatal(err)
	}
	v, err := pigeonhole.ParseVoucherCode(out)
	if err != nil {
		t.Fatalf("stdout %q: %v", out, err)
	}
	if !strings.Contains(errs, "check "+pigeonhole.VoucherCheck(v)) {
		t.Fatalf("stderr %q", errs)
	}
	if _, _, err := runVoucher(t, cfgPath, "new", "--name", "alice"); err == nil {
		t.Fatal("same name twice")
	}
	out, _, err = runVoucher(t, cfgPath, "list")
	if err != nil || !strings.Contains(out, "alice") || !strings.Contains(out, "pending") || !strings.Contains(out, pigeonhole.VoucherCheck(v)) {
		t.Fatalf("list %q %v", out, err)
	}
	loaded, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if notes := startupNotes(loaded); len(notes) != 1 || !strings.Contains(notes[0], "1 pending vouchers, 0 links") {
		t.Fatalf("notes %q", notes)
	}
	if _, _, err := runVoucher(t, cfgPath, "revoke", "--name", "alice"); err != nil {
		t.Fatal(err)
	}
	if out, _, _ = runVoucher(t, cfgPath, "list"); strings.Contains(out, "alice") {
		t.Fatalf("after revoke %q", out)
	}
	if _, _, err := runVoucher(t, cfgPath, "list", "--listener", "other"); err == nil {
		t.Fatal("unknown listener")
	}
	if _, _, err := runVoucher(t, cfgPath, "new"); err == nil {
		t.Fatal("no --name")
	}
}
