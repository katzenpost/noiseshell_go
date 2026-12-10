package privsep

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// hostLines are the URLs an operator publishes for a listener bound to
// addr (PLAN section 6). A wildcard listen address yields one line per
// address a remote client can dial (no loopback or link-local), or a
// line with the hostname when there is none. A unix socket has no
// host:port to dial and yields none.
func hostLines(addr, protocol string, public []byte, ifaceAddrs func() ([]net.Addr, error), hostname func() (string, error)) []string {
	if strings.HasPrefix(addr, tcp.SchemeUnix) {
		return nil
	}
	addr = strings.TrimPrefix(addr, tcp.SchemeTCP)
	q := url.Values{}
	q.Set(HostLineProto, protocol)
	q.Set(HostLineKey, base64.StdEncoding.EncodeToString(public))
	// Built by hand: url.URL.String would re-escape the already
	// query-encoded fragment.
	line := func(hostport string) string { return HostLineScheme + "://" + hostport + "/#" + q.Encode() }

	host, port, err := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsUnspecified() {
		return []string{line(addr)}
	}
	var lines []string
	if as, err := ifaceAddrs(); err == nil {
		for _, a := range as {
			if ip := ipOf(a); dialable(ip) {
				lines = append(lines, line(net.JoinHostPort(ip.String(), port)))
			}
		}
	}
	if len(lines) == 0 {
		if h, err := hostname(); err == nil {
			host = h
		}
		lines = append(lines, line(net.JoinHostPort(host, port)))
	}
	return lines
}

// systemHostLines is hostLines over this host's interfaces.
func systemHostLines(addr, protocol string, public []byte) []string {
	return hostLines(addr, protocol, public, net.InterfaceAddrs, os.Hostname)
}

func ipOf(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	}
	return nil
}

func dialable(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

// ConfigHostLines are the host lines of every listener in cfg, from its
// host key's public header and protocol files, without binding anything:
// what an operator hands to clients (noisesh-keygen host add). A listener
// on port 0 has no fixed port to publish and gets its configured address.
func ConfigHostLines(cfg *config.Server) ([]string, error) {
	f, err := keyfile.Load(cfg.HostKey)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, lc := range cfg.Listeners {
		p, err := config.LoadProtocolNamed(cfg.Protocols, lc.Protocol)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(p.Protocol.Scheme(), f.Scheme) {
			return nil, fmt.Errorf("%w: key is %s, protocol %q needs %s", ErrSchemeMismatch, f.Scheme, lc.Protocol, p.Protocol.Scheme())
		}
		str, err := p.Protocol.String()
		if err != nil {
			return nil, err
		}
		lines = append(lines, systemHostLines(lc.Listen, str, f.Pub)...)
	}
	return lines, nil
}
