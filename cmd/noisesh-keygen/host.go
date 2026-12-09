package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/privsep"
	"github.com/katzenpost/noiseshell_go/protocol"
)

var (
	errHostLine         = errors.New("host line must be noisesh://host:port/#proto=<Noise string>&key=<base64 or PEM public key>")
	errProtocolConflict = errors.New("a different protocol file with that name exists; pass --" + flagName)
)

func hostCommand() *cobra.Command {
	h := &cobra.Command{Use: "host", Short: "known hosts"}
	h.AddCommand(hostAddCommand())
	return h
}

// HostLine is a parsed noisesh:// URL.
type HostLine struct {
	Address  string
	Protocol protocol.Instance
	Key      []byte
}

// ParseHostLine parses noisesh://host:port/#proto=...&key=... (PLAN
// section 6). The protocol instance takes the given name.
func ParseHostLine(s, name string) (*HostLine, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != privsep.HostLineScheme || u.Host == "" || u.Fragment == "" {
		return nil, fmt.Errorf("%w: %q", errHostLine, s)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("%w: %v", errHostLine, err)
	}
	// The fragment is query-encoded, so + and / in base64 survive only in
	// its escaped form.
	q, err := url.ParseQuery(u.EscapedFragment())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHostLine, err)
	}
	protoStr, keyStr := q.Get(privsep.HostLineProto), q.Get(privsep.HostLineKey)
	if protoStr == "" || keyStr == "" {
		return nil, fmt.Errorf("%w: proto and key are required", errHostLine)
	}
	in, err := protocol.Parse(name, protoStr)
	if err != nil {
		return nil, err
	}
	var key []byte
	if strings.Contains(keyStr, "-----BEGIN") {
		kind := keyfile.KindKEM
		if in.Kind == protocol.KindNoise {
			kind = keyfile.KindNIKE
		}
		pub, err := keyfile.ParsePublicPEM([]byte(keyStr), kind)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(pub.Scheme, in.Scheme()) {
			return nil, fmt.Errorf("%w: key is %s, protocol needs %s", errHostLine, pub.Scheme, in.Scheme())
		}
		key = pub.Public
	} else {
		key, err = base64.StdEncoding.DecodeString(keyStr)
		if err != nil {
			return nil, fmt.Errorf("%w: key: %v", errHostLine, err)
		}
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("%w: empty key", errHostLine)
	}
	return &HostLine{Address: u.Host, Protocol: in, Key: key}, nil
}

func hostAddCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add <noisesh://host:port/#proto=...&key=... | -> [--name <protocol name>]",
		Short: "record a server's host line as a known-hosts entry and protocol file",
		Long: `add parses the line a server operator publishes (noiseshd prints it at
start), pins the host key in $XDG_CONFIG_HOME/noisesh/known_hosts.toml under
host:port, and writes the protocol instance to
$XDG_CONFIG_HOME/noisesh/protocols/<name>.toml unless an identical file is
already there. A [[host]] entry naming that protocol then connects.

"-" reads the host line from stdin instead: a Classic McEliece host key
makes the line about 2 MB, more than one command-line argument may hold.`,
		Args: cobra.ExactArgs(1),
	}
	cmd.Flags().String(flagName, defaultProtocolName, "name of the protocol file to write")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString(flagName)
		line := args[0]
		if line == "-" {
			b, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHostLineSize+1))
			if err != nil {
				return err
			}
			if len(b) > maxHostLineSize {
				return fmt.Errorf("%w: longer than %d bytes", errHostLine, maxHostLineSize)
			}
			line = strings.TrimSpace(string(b))
		}
		hl, err := ParseHostLine(line, name)
		if err != nil {
			return err
		}
		dir, err := config.ConfigDir()
		if err != nil {
			return err
		}
		protoPath, err := writeProtocolIfNew(filepath.Join(dir, config.ProtocolsDir, name+protocolFileSuffix), hl.Protocol)
		if err != nil {
			return err
		}
		khPath := filepath.Join(dir, config.KnownHostsFile)
		kh, err := config.LoadKnownHosts(khPath)
		if err != nil {
			return err
		}
		kh.Add(config.KnownHost{Address: hl.Address, Scheme: hl.Protocol.Scheme(), Key: hl.Key})
		if err := config.SaveKnownHosts(khPath, kh); err != nil {
			return err
		}
		s, _ := hl.Protocol.String()
		fmt.Fprintf(cmd.OutOrStdout(), "known host: %s %s %s\nprotocol:   %s (%s)\n", hl.Address, keyfile.Fingerprint(hl.Protocol.Scheme(), hl.Key), hl.Protocol.Scheme(), protoPath, s)
		return nil
	}
	return cmd
}

// writeProtocolIfNew writes the protocol file unless an identical one
// exists; a different file under the same name is an error.
func writeProtocolIfNew(path string, in protocol.Instance) (string, error) {
	if fh, err := os.Open(path); err == nil {
		defer fh.Close()
		p, err := config.DecodeProtocol(fh)
		if err != nil {
			return "", err
		}
		have, _ := p.Protocol.String()
		want, _ := in.String()
		if have != want {
			return "", fmt.Errorf("%w: %s has %s, host line says %s", errProtocolConflict, path, have, want)
		}
		return path, nil
	}
	b, err := toml.Marshal(config.ProtocolFile{Protocol: in})
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), keyfile.DirMode); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, b, keyfile.PublicFileMode)
}
