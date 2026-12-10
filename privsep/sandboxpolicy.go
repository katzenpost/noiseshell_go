package privsep

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/sandbox"
)

// SandboxedRoles are the roles that confine themselves and report a
// SandboxStatus to the broker. The session role runs the user's programs
// with the user's authority and is not sandboxed.
var SandboxedRoles = []string{RoleKey, RoleTransport}

// ErrSandbox is the broker refusing to run because the sandbox policy is
// not met (the default policy, config.SandboxRequired).
var ErrSandbox = errors.New("privsep: sandbox policy")

// PartialAck is the token an operator lists in sandbox_allow_partial to
// accept a role's partial confinement: "<role>-<code>", e.g.
// "transport-quic".
func PartialAck(role, code string) string { return role + "-" + code }

// sandboxPolicy is the broker's reading of the sandbox config keys.
type sandboxPolicy struct {
	required bool
	allow    map[string]bool
}

// newSandboxPolicy validates sandbox and sandbox_allow_partial: an
// acknowledgement must name a sandboxed role and a known partial code, so
// a typo is a startup error rather than a silent refusal later.
func newSandboxPolicy(cfg *config.Server) (sandboxPolicy, error) {
	p := sandboxPolicy{required: cfg.Sandbox != config.SandboxBestEffort, allow: map[string]bool{}}
	var known []string
	for _, r := range SandboxedRoles {
		for _, c := range sandbox.PartialCodes {
			known = append(known, PartialAck(r, c))
		}
	}
	for _, a := range cfg.SandboxAllowPartial {
		if !slices.Contains(known, a) {
			return p, fmt.Errorf("%w: sandbox_allow_partial entry %q is not one of %q", ErrSandbox, a, known)
		}
		p.allow[a] = true
	}
	return p, nil
}

// CheckSandboxStartup refuses, under config.SandboxRequired, the two ways
// of running unconfined on purpose: the NOISESH_NO_SANDBOX diagnostic
// switch and --no-privsep (every role in the unsandboxed broker). Both
// need sandbox = "best-effort".
func CheckSandboxStartup(cfg *config.Server, noPrivsep bool, log *slog.Logger) error {
	if cfg.Sandbox == config.SandboxBestEffort {
		if os.Getenv(sandbox.EnvDisable) == "1" || noPrivsep {
			log.Warn("sandbox = best-effort: roles run unconfined", "env", sandbox.EnvDisable, "no_privsep", noPrivsep)
		}
		return nil
	}
	if os.Getenv(sandbox.EnvDisable) == "1" {
		return fmt.Errorf("%w: %s=1 with sandbox = %q; set sandbox = %q in the server config to run unconfined", ErrSandbox, sandbox.EnvDisable, config.SandboxRequired, config.SandboxBestEffort)
	}
	if noPrivsep {
		return fmt.Errorf("%w: --%s runs every role unconfined, refused with sandbox = %q; set sandbox = %q in the server config", ErrSandbox, NoPrivsepFlag, config.SandboxRequired, config.SandboxBestEffort)
	}
	return nil
}

// check applies the policy to one role's report, logging it at Info (Warn
// when it is less than full). It returns an error, under required, for
// none and for an unacknowledged partial.
func (p sandboxPolicy) check(st SandboxStatus, log *slog.Logger) error {
	attrs := []any{"role", st.Role, "mechanism", st.Mechanism, "mode", st.Mode, "reason", st.Reason}
	switch sandbox.Mode(st.Mode) {
	case sandbox.ModeFull:
		log.Info("sandbox status", attrs...)
		return nil
	case sandbox.ModePartial:
		ack := PartialAck(st.Role, st.Partial)
		if !p.required || p.allow[ack] {
			log.Warn("sandbox status", append(attrs, "acknowledged", p.allow[ack])...)
			return nil
		}
		log.Error("sandbox status", attrs...)
		return fmt.Errorf("%w: the %s role is only partially confined (%s); acknowledge it with sandbox_allow_partial = [%q] or set sandbox = %q", ErrSandbox, st.Role, st.Reason, ack, config.SandboxBestEffort)
	case sandbox.ModeNone:
		if !p.required {
			log.Warn("sandbox status", attrs...)
			return nil
		}
		log.Error("sandbox status", attrs...)
		return fmt.Errorf("%w: the %s role is not confined (%s); refusing with sandbox = %q (set sandbox = %q to run unconfined)", ErrSandbox, st.Role, st.Reason, config.SandboxRequired, config.SandboxBestEffort)
	}
	return fmt.Errorf("%w: the %s role reported unknown mode %q", ErrSandbox, st.Role, st.Mode)
}

// statusOf builds a role's IPC report from its sandbox status.
func statusOf(role string, st sandbox.Status) SandboxStatus {
	return SandboxStatus{Role: role, Mechanism: st.Mechanism, Mode: string(st.Mode), Reason: st.Reason, Partial: st.Partial}
}
