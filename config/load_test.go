package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/katzenpost/noiseshell_go/protocol"
)

// The example client config from PLAN section 6, plus the socks host from
// section 3.1.
const exampleClient = `
[defaults]
protocol = "pq-default"
agent    = true

[[host]]
name     = "build"
address  = "build.example.net:7447"
user     = "d"
identity = "work"
transport = "quic"

[[host]]
name     = "hidden"
address  = "pigeonhole:abc123..."
transport = "katzenpost"
protocol  = "pq-paranoid"

[[host]]
name      = "onion"
address   = "abc...xyz.onion:7447"
transport = "socks"
proxy     = "socks5://127.0.0.1:9050"
`

const exampleServer = `
[[listener]]
transport = "tcp"
listen    = "unix:/var/run/noisesh/onion.sock"   # or "tcp:127.0.0.1:7447"
protocol  = "pq-default"
`

const exampleProtocol = `
[protocol]
name   = "pq-default"             # human label
kind   = "pqnoise"                # pqnoise | noise
kem    = "MLKEM768-X25519"        # hpqc kem/schemes name; required for pqnoise
cipher = "ChaChaPoly"             # ChaChaPoly | AESGCM
hash   = "BLAKE2b"                # BLAKE2b | BLAKE2s | SHA256 | SHA512
`

func TestClientExample(t *testing.T) {
	c, err := DecodeClient(strings.NewReader(exampleClient))
	if err != nil {
		t.Fatal(err)
	}
	if c.Defaults.Protocol != "pq-default" || !c.Defaults.Agent {
		t.Fatalf("defaults %+v", c.Defaults)
	}
	if len(c.Hosts) != 3 {
		t.Fatalf("hosts %d", len(c.Hosts))
	}
	b := c.Host("build")
	if b == nil || b.Address != "build.example.net:7447" || b.User != "d" || b.Identity != "work" || b.Transport != "quic" {
		t.Fatalf("build %+v", b)
	}
	if h := c.Host("hidden"); h == nil || h.Protocol != "pq-paranoid" || h.Transport != "katzenpost" {
		t.Fatalf("hidden %+v", h)
	}
	if o := c.Host("onion"); o == nil || o.Proxy != "socks5://127.0.0.1:9050" || o.Transport != "socks" {
		t.Fatalf("onion %+v", o)
	}
	if c.Host("nope") != nil {
		t.Fatal("unknown host must be nil")
	}
}

func TestServerExample(t *testing.T) {
	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Listeners) != 1 || s.Listeners[0].Listen != "unix:/var/run/noisesh/onion.sock" || s.Listeners[0].Transport != "tcp" {
		t.Fatalf("%+v", s.Listeners)
	}
}

func TestServerRefusesNoListen(t *testing.T) {
	for _, src := range []string{"", "[[listener]]\ntransport = \"quic\"\nprotocol = \"pq-default\"\n"} {
		_, err := DecodeServer(strings.NewReader(src))
		if !errors.Is(err, ErrNoListener) {
			t.Fatalf("%q: want ErrNoListener, got %v", src, err)
		}
	}
}

func TestProtocolExample(t *testing.T) {
	p, err := DecodeProtocol(strings.NewReader(exampleProtocol))
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Protocol.String()
	if err != nil {
		t.Fatal(err)
	}
	if s != "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b" {
		t.Fatalf("got %q", s)
	}
	bad := strings.Replace(exampleProtocol, "MLKEM768-X25519", "RSA", 1)
	if _, err := DecodeProtocol(strings.NewReader(bad)); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

func TestUnknownKeyHasLineNumber(t *testing.T) {
	src := "[defaults]\nprotocol = \"x\"\ncolour = \"blue\"\n"
	_, err := DecodeClient(strings.NewReader(src))
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "colour") || !strings.Contains(msg, "3") {
		t.Fatalf("error must name the key and line: %q", msg)
	}
}

func TestXDGDirs(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xc")
	t.Setenv("XDG_DATA_HOME", "/tmp/xd")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/xr")
	for _, c := range []struct {
		f    func() (string, error)
		want string
	}{{ConfigDir, "/tmp/xc/noisesh"}, {DataDir, "/tmp/xd/noisesh"}, {RuntimeDir, "/tmp/xr/noisesh"}} {
		got, err := c.f()
		if err != nil || got != c.want {
			t.Fatalf("got %q, %v; want %q", got, err, c.want)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	if _, err := RuntimeDir(); err == nil {
		t.Fatal("unset runtime dir must error")
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/x")
	if got, _ := ConfigDir(); got != "/home/x/.config/noisesh" {
		t.Fatalf("fallback %q", got)
	}
}

func TestFileRoot(t *testing.T) {
	s, err := DecodeServer(strings.NewReader(exampleServer + "\n[file]\nroot = \"~/pub\"\nread_only = true\ndeny = [\"tree\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.File.RootFor("/home/d") != "/home/d/pub" || !s.File.ReadOnly || len(s.File.Deny) != 1 {
		t.Fatalf("%+v", s.File)
	}
	s, _ = DecodeServer(strings.NewReader(exampleServer))
	if s.File.Root != DefaultFileRoot || s.File.RootFor("/home/d") != "/home/d" {
		t.Fatalf("default root %+v", s.File)
	}
	if (&File{Root: "/srv/files"}).RootFor("/home/d") != "/srv/files" {
		t.Fatal("absolute root")
	}
	if _, err := DecodeServer(strings.NewReader(exampleServer + "\n[file]\nroot = \"relative\"\n")); !errors.Is(err, ErrFileRoot) {
		t.Fatalf("relative root: %v", err)
	}
}

func TestForwardingTable(t *testing.T) {
	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if l, r, g := s.Forwarding.Resolved(); !l || !r || g {
		t.Fatalf("defaults %v %v %v", l, r, g)
	}
	s, err = DecodeServer(strings.NewReader(exampleServer + "\n[forwarding]\nallow_local = false\ngateway_ports = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if l, r, g := s.Forwarding.Resolved(); l || !r || !g {
		t.Fatalf("set %v %v %v", l, r, g)
	}
}

// The system directory defaults to /etc/noisesh and every server default
// derived from it follows a link-time override (the FreeBSD port sets
// /usr/local/etc/noisesh).
func TestSystemConfigDirOverride(t *testing.T) {
	if SystemConfigDir != DefaultSystemConfigDir || DefaultSystemConfigDir != "/etc/noisesh" {
		t.Fatalf("SystemConfigDir %q, default %q", SystemConfigDir, DefaultSystemConfigDir)
	}
	const local = "/usr/local/etc/noisesh"
	SystemConfigDir = local
	t.Cleanup(func() { SystemConfigDir = DefaultSystemConfigDir })
	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if s.HostKey != local+"/"+HostKeyFile || s.Protocols != local+"/"+ProtocolsDir {
		t.Fatalf("defaults %q %q", s.HostKey, s.Protocols)
	}
	p, err := SystemAuthorizedPath("alice")
	if err != nil || p != local+"/"+AuthorizedDir+"/alice.toml" {
		t.Fatalf("authorized path %q %v", p, err)
	}
}

// The sandbox policy defaults to required; best-effort and an
// acknowledged partial parse; anything else is refused.
func TestServerSandboxPolicy(t *testing.T) {
	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if s.Sandbox != SandboxRequired || DefaultSandbox != SandboxRequired {
		t.Fatalf("default sandbox %q", s.Sandbox)
	}
	s, err = DecodeServer(strings.NewReader("sandbox = \"best-effort\"\nsandbox_allow_partial = [\"transport-quic\"]\n" + exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if s.Sandbox != SandboxBestEffort || len(s.SandboxAllowPartial) != 1 || s.SandboxAllowPartial[0] != "transport-quic" {
		t.Fatalf("%q %q", s.Sandbox, s.SandboxAllowPartial)
	}
	if _, err := DecodeServer(strings.NewReader("sandbox = \"off\"\n" + exampleServer)); !errors.Is(err, ErrSandboxPolicy) {
		t.Fatalf("want ErrSandboxPolicy, got %v", err)
	}
}
