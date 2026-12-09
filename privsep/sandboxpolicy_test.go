package privsep

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/sandbox"
)

func policyFor(t *testing.T, mode string, allow ...string) sandboxPolicy {
	t.Helper()
	p, err := newSandboxPolicy(&config.Server{Sandbox: mode, SandboxAllowPartial: allow})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	fullStatus    = SandboxStatus{Role: RoleKey, Mechanism: sandbox.MechanismCapsicum, Mode: string(sandbox.ModeFull)}
	quicStatus    = SandboxStatus{Role: RoleTransport, Mechanism: sandbox.MechanismCapsicum, Mode: string(sandbox.ModePartial), Partial: sandbox.PartialQUIC}
	noneStatus    = SandboxStatus{Role: RoleTransport, Mechanism: sandbox.MechanismNone, Mode: string(sandbox.ModeNone)}
	unknownStatus = SandboxStatus{Role: RoleKey, Mode: "half"}
)

// Under required: full passes, none and an unacknowledged partial are
// refused, an acknowledged partial passes. Under best-effort everything
// known passes. An unknown mode is always refused.
func TestSandboxPolicyCheck(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	cases := []struct {
		name string
		p    sandboxPolicy
		st   SandboxStatus
		ok   bool
	}{
		{"required full", policyFor(t, config.SandboxRequired), fullStatus, true},
		{"required none", policyFor(t, config.SandboxRequired), noneStatus, false},
		{"required partial unacknowledged", policyFor(t, config.SandboxRequired), quicStatus, false},
		{"required partial acknowledged", policyFor(t, config.SandboxRequired, "transport-quic"), quicStatus, true},
		{"required other partial acknowledged", policyFor(t, config.SandboxRequired, "key-quic"), quicStatus, false},
		{"best-effort none", policyFor(t, config.SandboxBestEffort), noneStatus, true},
		{"best-effort partial", policyFor(t, config.SandboxBestEffort), quicStatus, true},
		{"unknown mode", policyFor(t, config.SandboxBestEffort), unknownStatus, false},
	}
	for _, c := range cases {
		err := c.p.check(c.st, log)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
		if err != nil && !errors.Is(err, ErrSandbox) {
			t.Errorf("%s: %v is not ErrSandbox", c.name, err)
		}
	}
}

// A misspelt acknowledgement is a startup error, not a silent refusal.
func TestSandboxPolicyRejectsUnknownAck(t *testing.T) {
	_, err := newSandboxPolicy(&config.Server{Sandbox: config.SandboxRequired, SandboxAllowPartial: []string{"transport-qiuc"}})
	if !errors.Is(err, ErrSandbox) {
		t.Fatalf("want ErrSandbox, got %v", err)
	}
	if PartialAck(RoleTransport, sandbox.PartialQUIC) != "transport-quic" {
		t.Fatal("ack token spelling changed; the docs name transport-quic")
	}
}

// NOISESH_NO_SANDBOX=1 and --no-privsep are startup errors under required
// and allowed under best-effort.
func TestCheckSandboxStartup(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	req := &config.Server{Sandbox: config.SandboxRequired}
	best := &config.Server{Sandbox: config.SandboxBestEffort}
	if err := CheckSandboxStartup(req, false, log); err != nil {
		t.Fatal(err)
	}
	if err := CheckSandboxStartup(req, true, log); !errors.Is(err, ErrSandbox) {
		t.Fatalf("no-privsep under required: %v", err)
	}
	if err := CheckSandboxStartup(best, true, log); err != nil {
		t.Fatal(err)
	}
	t.Setenv(sandbox.EnvDisable, "1")
	if err := CheckSandboxStartup(req, false, log); !errors.Is(err, ErrSandbox) {
		t.Fatalf("%s=1 under required: %v", sandbox.EnvDisable, err)
	}
	if err := CheckSandboxStartup(best, false, log); err != nil {
		t.Fatal(err)
	}
}
