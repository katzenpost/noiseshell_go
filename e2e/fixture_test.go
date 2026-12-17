package e2e

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/socks/sockstest"
)

// runtimeDir is XDG_RUNTIME_DIR for every client run: a short path (unix
// socket names are limited) created by TestMain for the connection
// master sockets.
var runtimeDir string

// Binaries built once by TestMain.
var bins struct {
	dir                              string
	noisesh, noiseshd, keygen, agent string
	buildErr                         error
}

// fastKDF keeps key generation quick.
var fastKDF = []string{"--kdf-memory", "1024", "--kdf-time", "1"}

const (
	protoName   = "test"
	hostName    = "srv"
	cmdTimeout  = 90 * time.Second
	startupWait = 30 * time.Second
	// maxArgLen is the longest host line passed as an argument; longer
	// ones (Classic McEliece) go through stdin.
	maxArgLen = 64 << 10
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "noisesh-e2e-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bins.dir = dir
	if runtimeDir, err = os.MkdirTemp("/tmp", "nsrt"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bins.noisesh = filepath.Join(dir, "noisesh")
	bins.noiseshd = filepath.Join(dir, "noiseshd")
	bins.keygen = filepath.Join(dir, "noisesh-keygen")
	bins.agent = filepath.Join(dir, "noisesh-agent")
	for name, out := range map[string]string{"noisesh": bins.noisesh, "noiseshd": bins.noiseshd, "noisesh-keygen": bins.keygen, "noisesh-agent": bins.agent} {
		cmd := exec.Command("go", "build", "-o", out, "../cmd/"+name)
		if b, err := cmd.CombinedOutput(); err != nil {
			bins.buildErr = fmt.Errorf("build %s: %v\n%s", name, err, b)
			break
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.RemoveAll(runtimeDir)
	os.Exit(code)
}

// protoSpec selects the protocol instance a fixture uses.
type protoSpec struct {
	kind, scheme, keyKind string
}

var (
	classical = protoSpec{"noise", "x25519", "nike"}
	pq        = protoSpec{"pqnoise", "MLKEM768-X25519", "kem"}
	mceliece  = protoSpec{"pqnoise", "mceliece8192128-X25519", "kem"}
)

// fixture is one running noiseshd and a client configuration that reaches it.
type fixture struct {
	t          *testing.T
	transport  string
	proto      protoSpec
	serverHome string // NOISESH_HOME of the server
	clientHome string // NOISESH_HOME of the client
	address    string // host:port the client dials
	hostLine   string
	user       string
	proxy      *sockstest.Server
	daemon     *exec.Cmd
	daemonErr  bytes.Buffer
	logMu      sync.Mutex
	// noPrivsep runs the daemon with every role in one process; the
	// default is the privilege-separated daemon (PLAN section 4).
	noPrivsep bool
	transPID  int // the transport role's pid, from the startup log (privsep)
	keyPID    int // the key role's pid, likewise
	// fileRoot is the server's [file] root, a fresh directory per fixture.
	fileRoot string
	// rcStart runs the daemon as an rc script does (startOptions.rcStart).
	rcStart bool
}

// startOptions parametrise a fixture beyond transport and protocol.
type startOptions struct {
	transport string
	proto     protoSpec
	noPrivsep bool
	// fileToml is appended to the [file] table of the server config.
	fileToml string
	// rcStart runs the daemon as an rc script does: from / and without
	// HOME, so a session that took its directory from the daemon's
	// environment instead of the account would show it.
	rcStart bool
}

func localUser(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

// keygen runs noisesh-keygen with the given noisesh home.
func keygen(t *testing.T, home string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bins.keygen, args...)
	cmd.Env = homeEnv(home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("noisesh-keygen %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// keygenStdin is keygen with stdin.
func keygenStdin(t *testing.T, home, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bins.keygen, args...)
	cmd.Env = homeEnv(home)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("noisesh-keygen %v: %v\n%s", args, err, out)
	}
}

// homeEnv is a minimal environment with NOISESH_HOME set.
func homeEnv(home string) []string {
	env := []string{config.EnvHome + "=" + home, "SHELL=/bin/sh"}
	if runtimeDir != "" {
		env = append(env, "XDG_RUNTIME_DIR="+runtimeDir)
	}
	for _, k := range []string{"HOME", "PATH", "USER", "LOGNAME", "TMPDIR", "GOCACHE", "GOPATH", "GOMODCACHE", "GOFLAGS", "GOTOOLCHAIN", "GOPROXY", "CGO_ENABLED", "HIGHCTIDH_PORTABLE", "CC", "CGO_LDFLAGS", "CGO_CFLAGS"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// privsepRunnable reports whether the privilege-separated daemon can be
// exercised here. It runs the four roles and, run unprivileged, serves the
// invoking user from its XDG authorized file (what the tests set up). Run
// as root it switches uid and reads the account's real authorized file, a
// setup only the gated root-mode e2e provides (NOISESH_TEST_ROOT=1); so as
// root without that env the fixtures use --no-privsep, keeping the
// functional tests meaningful on a root CI while privsep is covered on the
// unprivileged runners.
func privsepRunnable() bool {
	return os.Geteuid() != 0 || os.Getenv("NOISESH_TEST_ROOT") == "1"
}

// start builds a daemon fixture: privilege-separated (the default) when
// that can run here, else single-process.
func start(t *testing.T, transportName string, proto protoSpec) *fixture {
	return startMode(t, transportName, proto, !privsepRunnable())
}

// startMode builds the server and client configuration, starts noiseshd
// (privilege-separated unless noPrivsep) and records its host key on the
// client side.
func startMode(t *testing.T, transportName string, proto protoSpec, noPrivsep bool) *fixture {
	t.Helper()
	return startWith(t, startOptions{transport: transportName, proto: proto, noPrivsep: noPrivsep})
}

// startWith is startMode with every option.
func startWith(t *testing.T, o startOptions) *fixture {
	t.Helper()
	f, cfgPath := setupServer(t, o, sandboxToml(o.transport, o.noPrivsep))
	f.startDaemon(cfgPath)
	f.setupClient()
	return f
}

// setupServer writes the host key, protocol, authorized client identity
// and noiseshd.toml (with extraToml at its top) and returns the config
// path, without starting the daemon.
func setupServer(t *testing.T, o startOptions, extraToml string) (*fixture, string) {
	t.Helper()
	transportName, proto, noPrivsep := o.transport, o.proto, o.noPrivsep
	if bins.buildErr != nil {
		t.Fatal(bins.buildErr)
	}
	root := t.TempDir()
	f := &fixture{
		t:          t,
		transport:  transportName,
		proto:      proto,
		noPrivsep:  noPrivsep,
		serverHome: filepath.Join(root, "server-home"),
		clientHome: filepath.Join(root, "client-home"),
		user:       localUser(t),
		fileRoot:   filepath.Join(root, "file-root"),
		rcStart:    o.rcStart,
	}
	if err := os.MkdirAll(f.fileRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	serverDir := f.serverHome
	if err := os.MkdirAll(serverDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Host key and protocol file.
	hostKey := filepath.Join(serverDir, config.HostKeyFile)
	keygen(t, f.serverHome, append([]string{"key", "new", "--kind", proto.keyKind, "--scheme", proto.scheme, "--out", hostKey, "--no-passphrase"}, fastKDF...)...)
	protoArgs := []string{"protocol", "new", "--kind", proto.kind, "--name", protoName, "--out", filepath.Join(serverDir, protoName+config.ProtocolFileSuffix)}
	if proto.kind == "noise" {
		protoArgs = append(protoArgs, "--nike", proto.scheme)
	} else {
		protoArgs = append(protoArgs, "--kem", proto.scheme)
	}
	keygen(t, f.serverHome, protoArgs...)
	// Client identity, authorized on the server.
	idPath := filepath.Join(f.clientHome, config.KeysDir, "id_"+strings.ToLower(proto.scheme))
	keygen(t, f.clientHome, append([]string{"key", "new", "--kind", proto.keyKind, "--scheme", proto.scheme, "--out", idPath, "--no-passphrase"}, fastKDF...)...)
	f.authorize(idPath + keyfile.PublicSuffix)

	// Listener and, for socks, the proxy in front of a tcp listener.
	listen, listenTransport := "127.0.0.1:0", transportName
	switch transportName {
	case transport.NameTCP:
		listen = "tcp:127.0.0.1:0"
	case transport.NameSOCKS:
		listen, listenTransport = "tcp:127.0.0.1:0", transport.NameTCP
		px, err := sockstest.Start()
		if err != nil {
			t.Fatal(err)
		}
		f.proxy = px
		t.Cleanup(func() { px.Close() })
	}
	serverToml := extraToml + fmt.Sprintf("host_key = %q\n\n[[listener]]\ntransport = %q\nlisten = %q\nprotocol = %q\n\n[file]\nroot = %q\n%s",
		hostKey, listenTransport, listen, protoName+config.ProtocolFileSuffix, f.fileRoot, o.fileToml)
	cfgPath := filepath.Join(serverDir, config.ServerConfigFile)
	if err := os.WriteFile(cfgPath, []byte(serverToml), 0o600); err != nil {
		t.Fatal(err)
	}
	return f, cfgPath
}

// setupClient pins the running daemon's host key and writes config.toml.
func (f *fixture) setupClient() {
	t := f.t
	t.Helper()
	if len(f.hostLine) > maxArgLen {
		keygenStdin(t, f.clientHome, f.hostLine, "host", "add", "-", "--name", protoName)
	} else {
		keygen(t, f.clientHome, "host", "add", f.hostLine, "--name", protoName)
	}
	clientToml := fmt.Sprintf("[defaults]\nprotocol = %q\n\n[[host]]\nname = %q\naddress = %q\ntransport = %q\nprotocol = %q\n", protoName, hostName, f.address, f.transport, protoName)
	if f.proxy != nil {
		clientToml += fmt.Sprintf("proxy = %q\n", f.proxy.URL())
	}
	if err := os.WriteFile(filepath.Join(f.clientHome, config.ClientConfigFile), []byte(clientToml), 0o600); err != nil {
		t.Fatal(err)
	}
}

// authorize appends the public key file to the server's authorized.toml.
func (f *fixture) authorize(pubPath string) {
	f.t.Helper()
	// As a user would: copy the .pub to the server and list it.
	b, err := os.ReadFile(pubPath)
	if err != nil {
		f.t.Fatal(err)
	}
	name := filepath.Base(pubPath)
	if err := os.WriteFile(filepath.Join(f.serverHome, name), b, keyfile.PublicFileMode); err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.serverHome, config.AuthorizedFile)
	a, err := config.LoadAuthorized(path)
	if err != nil {
		f.t.Fatal(err)
	}
	a.Keys = append(a.Keys, config.AuthorizedKey{File: name})
	if err := config.SaveAuthorized(path, a); err != nil {
		f.t.Fatal(err)
	}
}

// startDaemon runs noiseshd --no-privsep and waits for its host line.
func (f *fixture) startDaemon(cfgPath string) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	args := []string{"--config", cfgPath, "-v"}
	if f.noPrivsep {
		args = append(args, "--no-privsep")
	}
	cmd := exec.CommandContext(ctx, bins.noiseshd, args...)
	cmd.Env = homeEnv(f.serverHome)
	if f.rcStart {
		cmd.Env = slices.DeleteFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, "HOME=") })
		cmd.Dir = "/"
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	f.daemon = cmd
	f.t.Cleanup(func() {
		cancel()
		cmd.Wait()
		if f.t.Failed() {
			f.logMu.Lock()
			f.t.Logf("noiseshd stderr:\n%s", f.daemonErr.String())
			f.logMu.Unlock()
		}
	})
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		// A Classic McEliece host line is about 2 MB.
		sc.Buffer(nil, 8<<20)
		for sc.Scan() {
			line := sc.Text()
			f.logMu.Lock()
			f.daemonErr.WriteString(line + "\n")
			f.logMu.Unlock()
			if hl, ok := strings.CutPrefix(line, "host line: "); ok {
				select {
				case ready <- hl:
				default:
				}
			}
			if _, rest, ok := strings.Cut(line, "role=key pid="); ok {
				if n, err := strconv.Atoi(strings.Fields(rest)[0]); err == nil {
					f.logMu.Lock()
					f.keyPID = n
					f.logMu.Unlock()
				}
			}
			if _, rest, ok := strings.Cut(line, "role=transport pid="); ok {
				if n, err := strconv.Atoi(strings.Fields(rest)[0]); err == nil {
					f.logMu.Lock()
					f.transPID = n
					f.logMu.Unlock()
				}
			}
		}
	}()
	select {
	case f.hostLine = <-ready:
	case <-time.After(startupWait):
		f.t.Fatalf("noiseshd did not start:\n%s", f.daemonErr.String())
	}
	u, err := url.Parse(f.hostLine)
	if err != nil {
		f.t.Fatal(err)
	}
	f.address = u.Host
	if _, _, err := net.SplitHostPort(f.address); err != nil {
		f.t.Fatal(err)
	}
}

// transportPID waits for the transport role's spawn line, which the
// daemon may log after the host line start waits for.
func (f *fixture) transportPID() int {
	for deadline := time.Now().Add(startupWait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		f.logMu.Lock()
		pid := f.transPID
		f.logMu.Unlock()
		if pid != 0 {
			return pid
		}
	}
	return 0
}

// result of one noisesh run.
type result struct {
	stdout, stderr []byte
	code           int
}

// noisesh runs the client with stdin and returns its output and exit code.
func (f *fixture) noisesh(stdin io.Reader, args ...string) result {
	f.t.Helper()
	return f.run(stdin, nil, bins.noisesh, args...)
}

// run executes a program with the client's XDG environment plus extra env.
func (f *fixture) run(stdin io.Reader, extraEnv []string, prog string, args ...string) result {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = append(homeEnv(f.clientHome), extraEnv...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		f.t.Fatalf("%s %v: %v", prog, args, err)
	}
	return result{out.Bytes(), errb.Bytes(), code}
}

// dest is user@srv.
func (f *fixture) dest() string { return f.user + "@" + hostName }

// each runs fn for every transport with the classical protocol.
func each(t *testing.T, fn func(t *testing.T, f *fixture)) {
	modes := []struct {
		name      string
		noPrivsep bool
	}{{"privsep", false}, {"no-privsep", true}}
	for _, m := range modes {
		if !m.noPrivsep && !privsepRunnable() {
			continue // privsep needs an unprivileged daemon or the root-mode env
		}
		t.Run(m.name, func(t *testing.T) {
			for _, tr := range []string{transport.NameQUIC, transport.NameTCP, transport.NameSOCKS} {
				t.Run(tr, func(t *testing.T) {
					fn(t, startMode(t, tr, classical, m.noPrivsep))
				})
			}
		})
	}
}

// sandboxedGOOS are the platforms with an in-process sandbox; elsewhere
// (macOS) the roles report none and the daemon needs best-effort.
var sandboxedGOOS = []string{"freebsd", "linux", "openbsd"}

// sandboxToml is the sandbox policy a fixture runs under: the default,
// required, wherever the roles can be confined, acknowledging the QUIC
// transport's partial confinement on FreeBSD; best-effort for
// --no-privsep and on platforms without a mechanism.
func sandboxToml(transportName string, noPrivsep bool) string {
	if noPrivsep || !slices.Contains(sandboxedGOOS, runtime.GOOS) {
		return fmt.Sprintf("sandbox = %q\n", config.SandboxBestEffort)
	}
	if transportName == transport.NameQUIC {
		return fmt.Sprintf("sandbox_allow_partial = [%q]\n", "transport-quic")
	}
	return ""
}

// daemonLog is the daemon's stderr so far.
func (f *fixture) daemonLog() string {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	return f.daemonErr.String()
}

// runDaemon runs noiseshd on cfgPath with extra environment until it
// exits or timeout passes, and returns its stderr and exit error. It is
// for configurations the daemon must refuse at startup.
func (f *fixture) runDaemon(cfgPath string, timeout time.Duration, extraEnv ...string) (string, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{"--config", cfgPath}
	if f.noPrivsep {
		args = append(args, "--no-privsep")
	}
	cmd := exec.CommandContext(ctx, bins.noiseshd, args...)
	cmd.Env = append(homeEnv(f.serverHome), extraEnv...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		f.t.Fatalf("noiseshd still running after %v; it should have refused:\n%s", timeout, stderr.String())
	}
	return stderr.String(), err
}
