package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// Client is config.toml.
type Client struct {
	Defaults Defaults `toml:"defaults"`
	Hosts    []Host   `toml:"host"`
}

// Defaults applies to every host entry that does not override it.
type Defaults struct {
	// Protocol names a protocol file by its "name" field.
	Protocol string `toml:"protocol"`
	// Agent asks noisesh-agent for static key operations.
	Agent bool `toml:"agent"`
}

// Host is one [[host]] entry.
type Host struct {
	Name     string `toml:"name"`
	Address  string `toml:"address"`
	User     string `toml:"user,omitempty"`
	Identity string `toml:"identity,omitempty"`
	// Transport is a registered transport name; empty means the default.
	Transport string `toml:"transport,omitempty"`
	Protocol  string `toml:"protocol,omitempty"`
	// Proxy is the SOCKS5 proxy URL for the socks transport.
	Proxy string `toml:"proxy,omitempty"`
	// Daemon is the kpclientd socket for the pigeonhole transport, whose
	// Address is "pigeonhole:" and the service id; a client keeps no
	// state.
	Daemon string `toml:"daemon,omitempty"`
	// IdleTimeout bounds, for the quic transport, how long the connection
	// waits for a server it hears nothing from (QUIC max_idle_timeout;
	// the smaller of the two sides' values applies). Unset is the
	// transport's default, a year.
	IdleTimeout Duration `toml:"idle_timeout,omitempty"`
}

// Server is noiseshd.toml.
type Server struct {
	Listeners []Listener `toml:"listener"`
	// HostKey is the static private key file (unencrypted: an empty
	// passphrase); default /etc/noisesh/host_key.
	HostKey string `toml:"host_key,omitempty"`
	// AcceptEnv lists the environment variables an env request may set
	// (sshd's AcceptEnv); default DefaultAcceptEnv.
	AcceptEnv []string `toml:"accept_env,omitempty"`
	// Sandbox is the confinement policy, SandboxRequired (the default) or
	// SandboxBestEffort.
	Sandbox string `toml:"sandbox,omitempty"`
	// SandboxAllowPartial acknowledges partial confinements under
	// SandboxRequired, each "<role>-<code>", e.g. "transport-quic".
	SandboxAllowPartial []string `toml:"sandbox_allow_partial,omitempty"`
	// File is the [file] table: the file-mode root and policy.
	File File `toml:"file,omitempty"`
	// Forwarding is the [forwarding] table: sshd's AllowTcpForwarding and
	// GatewayPorts, minimal.
	Forwarding Forwarding `toml:"forwarding,omitempty"`
}

// Forwarding is the [forwarding] table. Absent keys take the defaults
// (DefaultForwardingAllowLocal and friends), which is why the fields are
// pointers: TOML cannot tell false from missing otherwise.
type Forwarding struct {
	// AllowLocal permits direct_tcp channels (the client's -L and -D).
	AllowLocal *bool `toml:"allow_local,omitempty"`
	// AllowRemote permits tcpip_forward (the client's -R).
	AllowRemote *bool `toml:"allow_remote,omitempty"`
	// GatewayPorts lets a remote forward bind to other than loopback.
	GatewayPorts *bool `toml:"gateway_ports,omitempty"`
}

// Resolved returns the three settings with the defaults filled in.
func (f *Forwarding) Resolved() (allowLocal, allowRemote, gatewayPorts bool) {
	return boolOr(f.AllowLocal, DefaultForwardingAllowLocal), boolOr(f.AllowRemote, DefaultForwardingAllowRemote), boolOr(f.GatewayPorts, DefaultForwardingGatewayPorts)
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// File is the [file] table of noiseshd.toml (PLAN section 3.4): the
// directory the file channel is confined to, per user, and sftp-server's
// policy knobs.
type File struct {
	// Root is the permitted root: DefaultFileRoot ("~", the account's
	// home), "~/sub" under it, or an absolute path shared by every account.
	Root string `toml:"root,omitempty"`
	// ReadOnly refuses every writing operation.
	ReadOnly bool `toml:"read_only,omitempty"`
	// Allow, when set, lists the only operations served; Deny lists
	// operations refused (applied first). Operation names are those of
	// the file protocol (docs/spec section 6).
	Allow []string `toml:"allow,omitempty"`
	Deny  []string `toml:"deny,omitempty"`
}

// RootFor resolves the file root for an account with the given home
// directory.
func (f *File) RootFor(home string) string {
	root := f.Root
	if root == "" {
		root = DefaultFileRoot
	}
	switch {
	case root == DefaultFileRoot:
		return home
	case strings.HasPrefix(root, DefaultFileRoot+"/"):
		return filepath.Join(home, root[len(DefaultFileRoot)+1:])
	}
	return root
}

// EnvAccepted reports whether an env request for name is honoured.
func (s *Server) EnvAccepted(name string) bool {
	for _, n := range s.AcceptEnv {
		if n == name {
			return true
		}
	}
	return false
}

// Listener is one [[listener]] entry; a server may run several, each with
// its own protocol instance, so an operator can migrate without a flag day.
type Listener struct {
	Transport string `toml:"transport"`
	// Listen is "tcp:host:port", "unix:/path", for quic "host:port", for
	// pigeonhole a label naming the service's directory under StateDir.
	Listen string `toml:"listen"`
	// Protocol is the path of the listener's protocol file; LoadServer
	// takes a relative path from the directory of the config file.
	Protocol string `toml:"protocol"`
	// Daemon and StateDir are the pigeonhole transport's kpclientd socket
	// and state directory (the service key and database, per label).
	Daemon   string `toml:"daemon,omitempty"`
	StateDir string `toml:"state_dir,omitempty"`
	// IdleTimeout bounds, for the quic transport, how long a connection
	// whose client has vanished (suspended, offline) is kept, and with it
	// the client's shell, waiting for the client to roam back (QUIC
	// max_idle_timeout; the smaller of the two sides' values applies).
	// Unset is the transport's default, a year, so a session waits for
	// its client as mosh's does.
	IdleTimeout Duration `toml:"idle_timeout,omitempty"`
}

// TransportOptions are the listener's transport settings.
func (l *Listener) TransportOptions() TransportOptions {
	return TransportOptions{Daemon: l.Daemon, StateDir: l.StateDir, IdleTimeout: time.Duration(l.IdleTimeout)}
}

// TransportOptions are the per-entry transport settings shared by hosts and
// listeners, mirrored into transport.Options by the caller (config does not
// import transport).
type TransportOptions struct {
	Proxy, Daemon, StateDir string
	IdleTimeout             time.Duration
}

// TransportOptions are the host's transport settings.
func (h *Host) TransportOptions() TransportOptions {
	return TransportOptions{Proxy: h.Proxy, Daemon: h.Daemon, IdleTimeout: time.Duration(h.IdleTimeout)}
}

// ProtocolFile is one protocol file, ~/.noisesh/<name>.toml.
type ProtocolFile struct {
	Protocol protocol.Instance `toml:"protocol"`
}

// ErrNoListener is returned when a server config has no usable listener
// (PLAN D5: the server never falls back to the default port).
var ErrNoListener = errors.New("config: no [[listener]] with a listen address; refusing to guess")

// ErrFileRoot is a [file] root that is neither "~", "~/..." nor absolute.
var ErrFileRoot = errors.New("config: [file] root must be \"~\", \"~/<dir>\" or an absolute path")

// ErrListenerProtocol is a [[listener]] without a protocol file.
var ErrListenerProtocol = errors.New("config: listener needs protocol, the path of its protocol file")

// ErrSandboxPolicy is an unknown "sandbox" value.
var ErrSandboxPolicy = errors.New("config: unknown sandbox policy")

// Validate enforces D5 and fills the defaults.
func (s *Server) Validate() error {
	for i, l := range s.Listeners {
		if l.Protocol == "" {
			return fmt.Errorf("%w: listener %d", ErrListenerProtocol, i+1)
		}
	}
	if s.HostKey == "" {
		s.HostKey = filepath.Join(SystemConfigDir, HostKeyFile)
	}
	if s.AcceptEnv == nil {
		s.AcceptEnv = append([]string(nil), DefaultAcceptEnv...)
	}
	if s.File.Root == "" {
		s.File.Root = DefaultFileRoot
	}
	if s.File.Root != DefaultFileRoot && !strings.HasPrefix(s.File.Root, DefaultFileRoot+"/") && !filepath.IsAbs(s.File.Root) {
		return fmt.Errorf("%w: %q", ErrFileRoot, s.File.Root)
	}
	switch s.Sandbox {
	case "":
		s.Sandbox = DefaultSandbox
	case SandboxRequired, SandboxBestEffort:
	default:
		return fmt.Errorf("%w: %q (want %q or %q)", ErrSandboxPolicy, s.Sandbox, SandboxRequired, SandboxBestEffort)
	}
	if len(s.Listeners) == 0 {
		return ErrNoListener
	}
	for i, l := range s.Listeners {
		if l.Listen == "" {
			return fmt.Errorf("%w (listener %d)", ErrNoListener, i+1)
		}
	}
	return nil
}

// Host returns the [[host]] entry with the given name, or nil.
func (c *Client) Host(name string) *Host {
	for i := range c.Hosts {
		if c.Hosts[i].Name == name {
			return &c.Hosts[i]
		}
	}
	return nil
}
