package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/katzenpost/hpqc/util"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

const (
	ttyPath            = "/dev/tty"
	maxPassphraseTries = 3
)

// loadAndDecrypt reads a key file and decrypts it client-side (like
// ssh-add): the empty passphrase first, then by prompting on the terminal.
func loadAndDecrypt(path string) (*keyfile.Key, error) {
	f, err := keyfile.Load(path)
	if err != nil {
		return nil, err
	}
	if k, err := keyfile.Decrypt(f, nil); err == nil {
		return k, nil
	} else if !errors.Is(err, keyfile.ErrPassphrase) {
		return nil, err
	}
	for i := 0; i < maxPassphraseTries; i++ {
		p, err := readPass(fmt.Sprintf("Enter passphrase for %s: ", path))
		if err != nil {
			return nil, err
		}
		k, err := keyfile.Decrypt(f, p)
		util.ExplicitBzero(p)
		if err == nil {
			return k, nil
		}
		if !errors.Is(err, keyfile.ErrPassphrase) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%s: %w", path, keyfile.ErrPassphrase)
}

// readPass is promptPass; tests replace it.
var readPass = promptPass

// onDecrypted sees each key add decrypts; tests replace it.
var onDecrypted = func(*keyfile.Key) {}

// promptPass reads a passphrase from the controlling terminal.
func promptPass(prompt string) ([]byte, error) {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal to prompt on")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no terminal to prompt on")
	}
	fmt.Fprint(tty, prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	return p, err
}
