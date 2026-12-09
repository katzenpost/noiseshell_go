package agent

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// TerminalConfirmer prompts on the controlling terminal; it returns nil
// (so confirm-required keys are refused) when there is no terminal, as
// ssh-agent does.
func TerminalConfirmer() Confirmer {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	isTTY := term.IsTerminal(int(tty.Fd()))
	tty.Close()
	if !isTTY {
		return nil
	}
	return func(dest, fingerprint, op string) (bool, error) {
		tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
		if err != nil {
			return false, err
		}
		defer tty.Close()
		if dest == "" {
			dest = "(unspecified)"
		}
		fmt.Fprintf(tty, ConfirmPrompt, fingerprint, dest, op)
		line, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil {
			return false, err
		}
		return strings.TrimSpace(line) == confirmYes, nil
	}
}
