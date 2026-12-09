package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
)

// sysconfVar is the link-time symbol packagers set (Makefile SYSCONFDIR).
const sysconfVar = "github.com/katzenpost/noiseshell_go/config.SystemConfigDir"

// helpFor builds noiseshd with the given ldflags and returns its --help.
func helpFor(t *testing.T, ldflags string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "noiseshd")
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("--help: %v\n%s", err, out)
	}
	return string(out)
}

// The default --config is under /etc/noisesh, and a packager's
// -X config.SystemConfigDir moves it (FreeBSD: /usr/local/etc/noisesh).
func TestConfigDefaultFollowsLinkTimeDir(t *testing.T) {
	if testing.Short() {
		t.Skip("builds noiseshd")
	}
	def := defaultOf(filepath.Join(config.DefaultSystemConfigDir, config.ServerConfigFile))
	if h := helpFor(t, ""); !strings.Contains(h, def) {
		t.Fatalf("default --config is not %s:\n%s", def, h)
	}
	const local = "/usr/local/etc/noisesh"
	h := helpFor(t, "-X "+sysconfVar+"="+local)
	if !strings.Contains(h, defaultOf(filepath.Join(local, config.ServerConfigFile))) {
		t.Fatalf("link-time SystemConfigDir not honoured:\n%s", h)
	}
}

// defaultOf is how the help text shows a flag's default path.
func defaultOf(path string) string { return `(default "` + path + `")` }
