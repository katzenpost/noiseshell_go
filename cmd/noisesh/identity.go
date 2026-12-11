package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	fpvisual "github.com/katzenpost/noiseshell_go/fingerprint"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/sshcompat"
)

var (
	errNoIdentity    = errors.New("no identity key: pass -i, set identity in the [[host]] entry, or create ~/.noisesh/keys/id_<scheme> with noisesh-keygen key new")
	errNoTerminal    = errors.New("identity key needs a passphrase and there is no terminal to ask on")
	errIdentityMatch = errors.New("no identity key matches the protocol's scheme")
)

// identityPaths lists the candidate key files in order: -i files, the
// host entry's identity (a path or a name under the keys directory), then
// the default id_<scheme>.
func identityPaths(explicit []string, hostIdentity, scheme string) ([]string, error) {
	if len(explicit) > 0 {
		return explicit, nil
	}
	data, err := config.Dir()
	if err != nil {
		return nil, err
	}
	keys := filepath.Join(data, config.KeysDir)
	if hostIdentity != "" {
		if strings.ContainsRune(hostIdentity, filepath.Separator) {
			return []string{hostIdentity}, nil
		}
		return []string{filepath.Join(keys, hostIdentity)}, nil
	}
	return []string{filepath.Join(keys, identityPrefix+strings.ToLower(scheme))}, nil
}

// loadIdentity picks the first candidate whose scheme matches and decrypts
// it: with the empty passphrase first, then from --passphrase-fd, then by
// prompting on the terminal.
func loadIdentity(paths []string, scheme string, passFD int) (noise.StaticKey, string, error) {
	var missing []string
	for _, p := range paths {
		f, err := keyfile.Load(p)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, p)
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", p, err)
		}
		if !strings.EqualFold(f.Scheme, scheme) {
			continue
		}
		k, err := decrypt(p, f, passFD)
		if err != nil {
			return nil, "", err
		}
		b, err := agent.SoftKey(k)
		if err != nil {
			return nil, "", err
		}
		return b, p, nil
	}
	if len(missing) == len(paths) {
		return nil, "", fmt.Errorf("%w (looked for %s)", errNoIdentity, strings.Join(missing, ", "))
	}
	return nil, "", fmt.Errorf("%w %s (candidates: %s)", errIdentityMatch, scheme, strings.Join(paths, ", "))
}

func decrypt(path string, f *keyfile.File, passFD int) (*keyfile.Key, error) {
	k, err := keyfile.Decrypt(f, nil)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, keyfile.ErrPassphrase) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if passFD != sshcompat.NoFD {
		pass, err := readPassFD(passFD)
		if err != nil {
			return nil, err
		}
		k, err := keyfile.Decrypt(f, pass)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return k, nil
	}
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTerminal
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil, errNoTerminal
	}
	for i := 0; i < maxPassphraseTries; i++ {
		fmt.Fprintf(tty, promptPassphrase, path)
		pass, err := term.ReadPassword(fd)
		fmt.Fprintln(tty)
		if err != nil {
			return nil, err
		}
		k, err := keyfile.Decrypt(f, pass)
		if err == nil {
			return k, nil
		}
		if !errors.Is(err, keyfile.ErrPassphrase) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil, fmt.Errorf("%s: %w", path, keyfile.ErrPassphrase)
}

// readPassFD reads a passphrase from an inherited descriptor, stripping one
// trailing newline.
func readPassFD(fd int) ([]byte, error) {
	f := os.NewFile(uintptr(fd), fmt.Sprintf("fd %d", fd))
	if f == nil {
		return nil, fmt.Errorf("%s: %d is not an open file descriptor", sshcompat.LongPassphraseFD, fd)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPassphraseSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPassphraseSize {
		return nil, fmt.Errorf("passphrase exceeds %d bytes", maxPassphraseSize)
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

// confirmHostKey asks on the terminal; it is nil (so PolicyAsk is strict)
// when there is no terminal.
func confirmHostKey() func(address, scheme, fingerprint string) (bool, error) {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	if !term.IsTerminal(int(tty.Fd())) {
		tty.Close()
		return nil
	}
	tty.Close()
	return func(address, scheme, fingerprint string) (bool, error) {
		tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
		if err != nil {
			return false, err
		}
		defer tty.Close()
		fmt.Fprintf(tty, promptHostKey, address, scheme, fingerprint)
		// The words and identicon to compare with the server's
		// noiseshd fingerprint.
		if art, err := fpvisual.Art(fingerprint, fpvisual.UseColour(tty)); err == nil {
			fmt.Fprint(tty, art)
		}
		if words, err := fpvisual.Words(fingerprint); err == nil {
			fmt.Fprintf(tty, promptWords, words)
		}
		fmt.Fprint(tty, promptContinue)
		line, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil {
			return false, err
		}
		return strings.TrimSpace(line) == answerYes, nil
	}
}
