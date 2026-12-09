package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
)

const (
	// DaemonStartTimeout bounds how long the parent waits for the
	// daemonised child to report that its socket is listening.
	DaemonStartTimeout = 10 * time.Second
	// childReadyFD is the ready descriptor's number in the child: the
	// first of exec.Cmd.ExtraFiles.
	childReadyFD = 3
	// readyOK is the child's success report; anything else is its error.
	readyOK = "ok"
	// cshSuffix marks a csh-family $SHELL, as ssh-agent decides.
	cshSuffix = "csh"
)

// shellKind selects the syntax of the printed commands.
type shellKind int

const (
	shellSh shellKind = iota
	shellCsh
)

// pickShell is -c, -s, or else csh when $SHELL ends in csh (ssh-agent's
// rule).
func pickShell(csh, sh bool, envShell string) (shellKind, error) {
	switch {
	case csh && sh:
		return 0, fmt.Errorf("-c and -s are exclusive")
	case csh:
		return shellCsh, nil
	case sh:
		return shellSh, nil
	case strings.HasSuffix(envShell, cshSuffix):
		return shellCsh, nil
	}
	return shellSh, nil
}

// writeEnv prints the commands that point the shell at the agent.
func writeEnv(w io.Writer, shell shellKind, sock string, pid int) {
	q := shQuote(sock)
	if shell == shellCsh {
		fmt.Fprintf(w, "setenv %s %s;\n", agent.EnvAuthSock, q)
		fmt.Fprintf(w, "setenv %s %d;\n", agent.EnvAgentPID, pid)
	} else {
		fmt.Fprintf(w, "%s=%s; export %s;\n", agent.EnvAuthSock, q, agent.EnvAuthSock)
		fmt.Fprintf(w, "%s=%d; export %s;\n", agent.EnvAgentPID, pid, agent.EnvAgentPID)
	}
	fmt.Fprintf(w, "echo Agent pid %d;\n", pid)
}

// shQuote leaves a plain path as it is and single-quotes anything else
// with an embedded quote written as quote, backslash-quote, quote, which
// sh and csh both accept.
func shQuote(s string) string {
	plain := s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@%,=", r))
	}) < 0
	if plain {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runDaemonise starts the agent in the background, as ssh-agent does. Go
// cannot fork, so it re-executes itself with --foreground, detached in a
// new session with its standard descriptors on /dev/null and its working
// directory at /, waits until the child reports its socket listening (or
// its error) on a pipe, and prints the shell commands.
func runDaemonise(w io.Writer, shell shellKind) error {
	path, err := agent.SocketPath()
	if err != nil {
		return err
	}
	if path, err = filepath.Abs(path); err != nil {
		return err
	}
	if strings.ContainsAny(path, "\n") {
		return fmt.Errorf("socket path %q contains a newline", path)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()
	r, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	child := exec.Command(exe, "--"+flagForeground, "--"+flagReadyFD, strconv.Itoa(childReadyFD))
	child.Stdin, child.Stdout, child.Stderr = devNull, devNull, devNull
	child.ExtraFiles = []*os.File{wr}
	child.Dir = "/"
	child.Env = append(os.Environ(), agent.EnvAuthSock+"="+path)
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = child.Start()
	wr.Close()
	if err != nil {
		return err
	}
	if err := awaitReady(r); err != nil {
		child.Process.Kill()
		child.Wait()
		return err
	}
	if c, err := agent.Dial(path); err != nil {
		child.Process.Kill()
		child.Wait()
		return fmt.Errorf("the agent reported ready but %s does not answer: %w", path, err)
	} else {
		c.Close()
	}
	pid := child.Process.Pid
	child.Process.Release()
	writeEnv(w, shell, path, pid)
	return nil
}

// awaitReady reads the child's report: readyOK, or its error text, or EOF
// if it died first.
func awaitReady(r *os.File) error {
	r.SetReadDeadline(time.Now().Add(DaemonStartTimeout))
	line, err := bufio.NewReader(r).ReadString('\n')
	line = strings.TrimSuffix(line, "\n")
	switch {
	case line == readyOK:
		return nil
	case line != "":
		return errors.New(line)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("the agent did not start within %v", DaemonStartTimeout)
	}
	return errors.New("the agent exited before listening")
}

// reportReady tells the daemonising parent how Listen went and closes the
// descriptor.
func reportReady(f *os.File, err error) {
	msg := readyOK
	if err != nil {
		msg = strings.ReplaceAll(err.Error(), "\n", " ")
	}
	fmt.Fprintln(f, msg)
	f.Close()
}

// runKill stops the agent named by NOISESH_AGENT_PID (SIGTERM), once
// verifyAgentPID confirms it is the agent on the socket, and prints
// the commands that unset the variables, as ssh-agent -k does.
func runKill(w io.Writer, shell shellKind) error {
	v := os.Getenv(agent.EnvAgentPID)
	if v == "" {
		return fmt.Errorf("%s is not set, cannot kill the agent", agent.EnvAgentPID)
	}
	pid, err := strconv.Atoi(v)
	if err != nil || pid <= 1 {
		return fmt.Errorf("%s=%q is not a process id", agent.EnvAgentPID, v)
	}
	if err := verifyAgentPID(pid); err != nil {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("kill %d: %w", pid, err)
	}
	unset := "unset"
	if shell == shellCsh {
		unset = "unsetenv"
	}
	fmt.Fprintf(w, "%s %s;\n%s %s;\necho Agent pid %d killed;\n", unset, agent.EnvAuthSock, unset, agent.EnvAgentPID, pid)
	return nil
}

// verifyAgentPID checks that pid is the process serving the agent socket
// (its peer pid, as the kernel records it, with our uid). The variable
// outlives the agent, and the pid may since belong to anything.
func verifyAgentPID(pid int) error {
	path, err := agent.SocketPath()
	if err != nil {
		return err
	}
	got, err := agent.AgentPID(path)
	if err != nil {
		return fmt.Errorf("not killing pid %d: cannot verify it is the agent on %s: %w", pid, path, err)
	}
	if got != pid {
		return fmt.Errorf("not killing pid %d: the agent on %s is pid %d", pid, path, got)
	}
	return nil
}
