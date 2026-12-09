package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	errEmptyPassphrase = errors.New("empty passphrase; pass --" + flagNoPass + " to store the key unprotected")
	errPassMismatch    = errors.New("passphrases do not match")
	errNoTerminal      = errors.New("no terminal to prompt on; use --" + flagPassFile + " or --" + flagPassFD)
)

// passSource is where a passphrase comes from: a file, an inherited file
// descriptor, nothing (explicitly), or the terminal.
type passSource struct {
	file   string
	fd     int
	noPass bool
}

// addPassFlags registers the three passphrase flags under the given names
// and returns a function that reads them.
func addPassFlags(cmd *cobra.Command, fileFlag, fdFlag, noFlag, what string) func() passSource {
	cmd.Flags().String(fileFlag, "", "read the "+what+" from this file (one trailing newline is stripped)")
	cmd.Flags().Int(fdFlag, noFD, "read the "+what+" from this file descriptor")
	cmd.Flags().Bool(noFlag, false, "use an empty "+what)
	return func() passSource {
		file, _ := cmd.Flags().GetString(fileFlag)
		fd, _ := cmd.Flags().GetInt(fdFlag)
		no, _ := cmd.Flags().GetBool(noFlag)
		return passSource{file: file, fd: fd, noPass: no}
	}
}

// read returns the passphrase. confirm asks the terminal twice (key new,
// new passphrase for passwd). An empty result is an error unless noPass.
func (s passSource) read(confirm bool, prompt string) ([]byte, error) {
	if s.noPass {
		return nil, nil
	}
	var pass []byte
	var err error
	switch {
	case s.file != "":
		pass, err = readPassFile(s.file)
	case s.fd != noFD:
		pass, err = readPassFD(s.fd)
	default:
		pass, err = readPassTerminal(confirm, prompt)
	}
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errEmptyPassphrase
	}
	return pass, nil
}

func readPassFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readPassStream(f)
}

func readPassFD(fd int) ([]byte, error) {
	f := os.NewFile(uintptr(fd), fmt.Sprintf("fd %d", fd))
	if f == nil {
		return nil, fmt.Errorf("--%s: %d is not an open file descriptor", flagPassFD, fd)
	}
	defer f.Close()
	return readPassStream(f)
}

// readPassStream reads the whole stream and strips one trailing newline
// (and a carriage return before it).
func readPassStream(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPassphraseSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPassphraseSize {
		return nil, fmt.Errorf("passphrase exceeds %d bytes", maxPassphraseSize)
	}
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b, nil
}

func readPassTerminal(confirm bool, prompt string) ([]byte, error) {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTerminal
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil, errNoTerminal
	}
	first, err := promptOnce(tty, fd, prompt)
	if err != nil {
		return nil, err
	}
	if !confirm {
		return first, nil
	}
	second, err := promptOnce(tty, fd, promptAgain)
	if err != nil {
		return nil, err
	}
	if string(first) != string(second) {
		return nil, errPassMismatch
	}
	return first, nil
}

func promptOnce(tty *os.File, fd int, prompt string) ([]byte, error) {
	w := bufio.NewWriter(tty)
	w.WriteString(prompt)
	w.Flush()
	pass, err := term.ReadPassword(fd)
	w.WriteString("\n")
	w.Flush()
	return pass, err
}
