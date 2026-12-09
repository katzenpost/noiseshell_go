package sshcompat

import (
	"fmt"
	"io"
)

// Keys printed by -G, in ssh -G's lowercase style.
const (
	cfgUser           = "user"
	cfgHostname       = "hostname"
	cfgPort           = "port"
	cfgAddressFamily  = "addressfamily"
	cfgRequestTTY     = "requesttty"
	cfgIdentityFile   = "identityfile"
	cfgSendEnv        = "sendenv"
	cfgRemoteCommand  = "remotecommand"
	cfgLocalForward   = "localforward"
	cfgRemoteForward  = "remoteforward"
	cfgDynamicForward = "dynamicforward"

	afAny   = "any"
	afInet  = "inet"
	afInet6 = "inet6"

	ttyAuto  = "auto"
	ttyNo    = "no"
	ttyYes   = "yes"
	ttyForce = "force"

	noneValue = "none"

	// OptionSendEnv is the -o key git uses to pass GIT_PROTOCOL.
	OptionSendEnv = "SendEnv"
)

// WriteConfig prints the resolved configuration for -G. defaultUser and
// defaultPort fill in what the command line left unset. It never touches
// the network.
func (inv *Invocation) WriteConfig(w io.Writer, defaultUser string, defaultPort int) error {
	user, port := inv.User, inv.Port
	if user == "" {
		user = defaultUser
	}
	if port == 0 {
		port = defaultPort
	}
	lines := []struct{ k, v string }{
		{cfgUser, user},
		{cfgHostname, inv.Host},
		{cfgPort, fmt.Sprint(port)},
		{cfgAddressFamily, inv.addressFamily()},
		{cfgRequestTTY, inv.requestTTY()},
	}
	for _, l := range lines {
		if _, err := fmt.Fprintf(w, "%s %s\n", l.k, l.v); err != nil {
			return err
		}
	}
	for _, id := range inv.Identities {
		if _, err := fmt.Fprintf(w, "%s %s\n", cfgIdentityFile, id); err != nil {
			return err
		}
	}
	for _, v := range inv.OptionValues(OptionSendEnv) {
		if _, err := fmt.Fprintf(w, "%s %s\n", cfgSendEnv, v); err != nil {
			return err
		}
	}
	for _, l := range []struct {
		k  string
		vs []string
	}{{cfgLocalForward, inv.LocalForwards}, {cfgRemoteForward, inv.RemoteForwards}, {cfgDynamicForward, inv.DynamicForwards}} {
		for _, v := range l.vs {
			if _, err := fmt.Fprintf(w, "%s %s\n", l.k, v); err != nil {
				return err
			}
		}
	}
	cmd := inv.Command
	if cmd == "" {
		cmd = noneValue
	}
	_, err := fmt.Fprintf(w, "%s %s\n", cfgRemoteCommand, cmd)
	return err
}

func (inv *Invocation) addressFamily() string {
	switch {
	case inv.IPv4 && !inv.IPv6:
		return afInet
	case inv.IPv6 && !inv.IPv4:
		return afInet6
	}
	return afAny
}

func (inv *Invocation) requestTTY() string {
	switch {
	case inv.NoPTY:
		return ttyNo
	case inv.ForceTTY >= MaxForceTTY:
		return ttyForce
	case inv.ForceTTY == 1:
		return ttyYes
	}
	return ttyAuto
}
