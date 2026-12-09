package privsep

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// child is one role process to spawn: its role flag, the files it inherits
// as ExtraFiles (entry i becomes descriptor extraFileBase+i), extra argv,
// and the credential and chroot the broker imposes at spawn.
type child struct {
	role    string
	files   []*os.File
	args    []string
	cred    *syscall.Credential
	chroot  string
	verbose bool
}

// spawn re-execs this same binary in the given role with its endowment.
// The child's stderr is the broker's, so its log fd and panics share the
// stream the operator watches.
func spawn(c child) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := append([]string{"--" + RoleFlag, c.role}, c.args...)
	if c.verbose {
		args = append(args, "-v")
	}
	cmd := exec.Command(exe, args...)
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = c.files
	cmd.SysProcAttr = procAttr(c.cred, c.chroot)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("privsep: spawn %s: %w", c.role, err)
	}
	return cmd, nil
}

// procAttr builds the child's SysProcAttr: a new session, the credential
// and chroot when given, and Pdeathsig where the OS has it so a child dies
// with the broker.
func procAttr(cred *syscall.Credential, chroot string) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setsid: true}
	if cred != nil {
		a.Credential = cred
	}
	if chroot != "" {
		a.Chroot = chroot
	}
	setPdeathsig(a)
	return a
}
