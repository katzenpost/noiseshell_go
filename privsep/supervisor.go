package privsep

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/all"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

// Supervisor is the broker process: it parses the config, opens the host
// key file and the listener sockets, spawns the key, transport and
// per-connection session roles, and answers the transport's authorization
// questions. It is the only privileged process and holds no session key
// and no network byte (PLAN section 4).
type Supervisor struct {
	cfg *config.Server
	log *slog.Logger

	scheme  string
	public  []byte
	kind    string
	Verbose bool

	listeners []boundListener
	authorize conn.Authorizer
	// userLookup resolves an account to spawn a session as; set in root mode.
	userLookup *conn.UserAuthorizer

	hostLinePrinted sync.Once

	// sandbox is the policy the roles' SandboxStatus reports are held to.
	sandbox sandboxPolicy
	// refused carries the sandbox policy refusal that ends Run.
	refused chan error
}

type boundListener struct {
	spec     ListenerSpec
	file     *os.File // the bound socket, handed to the transport
	addr     string
	protocol protocol.Instance
}

// NewSupervisor validates the config and reads the host key's public
// header (never its private half; the key process decrypts that).
func NewSupervisor(cfg *config.Server, log *slog.Logger) (*Supervisor, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	f, err := keyfile.Load(cfg.HostKey)
	if err != nil {
		return nil, err
	}
	policy, err := newSandboxPolicy(cfg)
	if err != nil {
		return nil, err
	}
	s := &Supervisor{cfg: cfg, log: log, scheme: f.Scheme, public: f.Pub, kind: f.Kind, sandbox: policy, refused: make(chan error, len(SandboxedRoles))}
	return s, nil
}

// Scheme, Public and Fingerprint describe the host key for the startup
// banner, from the public header alone.
func (s *Supervisor) Scheme() string      { return s.scheme }
func (s *Supervisor) Public() []byte      { return s.public }
func (s *Supervisor) Fingerprint() string { return keyfile.Fingerprint(s.scheme, s.public) }

// Bind opens every listener socket and loads its protocol, checking the
// scheme matches the host key.
func (s *Supervisor) Bind(ctx context.Context) error {
	for _, lc := range s.cfg.Listeners {
		name := lc.Transport
		if name == "" {
			name = transport.DefaultName
		}
		p, err := config.LoadProtocolNamed(s.cfg.Protocols, lc.Protocol)
		if err != nil {
			s.closeListeners()
			return err
		}
		if !strings.EqualFold(p.Protocol.Scheme(), s.scheme) {
			s.closeListeners()
			return fmt.Errorf("%w: key is %s, protocol %q needs %s", ErrSchemeMismatch, s.scheme, lc.Protocol, p.Protocol.Scheme())
		}
		ctor, err := all.Registry().Lookup(name)
		if err != nil {
			s.closeListeners()
			return err
		}
		tr, err := ctor(transport.Options{Daemon: lc.Daemon, StateDir: lc.StateDir})
		if err != nil {
			s.closeListeners()
			return err
		}
		f, err := tr.Bind(ctx, lc.Listen)
		if err != nil {
			s.closeListeners()
			return fmt.Errorf("privsep: bind %s %s: %w", name, lc.Listen, err)
		}
		spec := ListenerSpec{FD: NoFD, Transport: name, Protocol: p.Protocol, Framed: framedTransport(name), Listen: lc.Listen, Daemon: lc.Daemon, StateDir: lc.StateDir}
		addr := lc.Listen
		if f != nil {
			// A socket: the transport role inherits it. A transport without
			// one (pigeonhole) listens itself, before its sandbox.
			if addr, err = boundAddr(name, f); err != nil {
				s.closeListeners()
				return err
			}
			spec.FD = extraFileBase + fdTransportListener0 + s.fileCount()
		}
		s.listeners = append(s.listeners, boundListener{spec: spec, file: f, addr: addr, protocol: p.Protocol})
	}
	return nil
}

func (s *Supervisor) closeListeners() {
	for _, l := range s.listeners {
		if l.file != nil {
			l.file.Close()
		}
	}
	s.listeners = nil
}

// fileCount is how many listeners so far hand a socket to the transport.
func (s *Supervisor) fileCount() int {
	n := 0
	for _, l := range s.listeners {
		if l.file != nil {
			n++
		}
	}
	return n
}

// Addrs returns each listener's resolved address and host line for the
// startup banner.
func (s *Supervisor) Addrs() []string {
	var out []string
	for _, l := range s.listeners {
		out = append(out, fmt.Sprintf("%s %s protocol=%s", l.spec.Transport, l.addr, l.protocol.Name))
		if line := s.hostLine(l); line != "" {
			out = append(out, "host line: "+line)
		}
	}
	return out
}

// Run spawns the roles and serves authorizations until ctx ends. Each
// sandboxed role first reports its confinement; a report the sandbox
// policy refuses ends Run with an ErrSandbox error before any client is
// served.
func (s *Supervisor) Run(ctx context.Context) error {
	s.chooseAuthorizer()

	keyFile, err := os.Open(s.cfg.HostKey)
	if err != nil {
		return err
	}
	defer keyFile.Close()

	// The transport and the key share a socketpair the broker keeps no end
	// of; the broker and the transport share one the broker holds, and the
	// broker and the key one that carries the key's sandbox report only.
	keyEndT, keyEndK, err := ipc.RawPair()
	if err != nil {
		return err
	}
	brokerConn, transEndB, err := ipc.Pair()
	if err != nil {
		return err
	}
	keyStatus, keyStatusEnd, err := ipc.Pair()
	if err != nil {
		return err
	}
	defer keyStatus.Close()

	keyCmd, err := spawn(child{role: RoleKey, files: []*os.File{os.Stderr, keyFile, keyEndK, keyStatusEnd}, verbose: s.Verbose})
	if err != nil {
		return err
	}
	defer kill(keyCmd)
	keyEndK.Close()
	keyStatusEnd.Close()
	s.log.Info("spawned", "role", RoleKey, "pid", keyCmd.Process.Pid)

	tFiles := []*os.File{os.Stderr, transEndB, keyEndT}
	for _, l := range s.listeners {
		if l.file != nil {
			tFiles = append(tFiles, l.file)
		}
	}
	cfg := s.config() // capture before closing the broker's listener copies
	transCmd, err := spawn(child{role: RoleTransport, files: tFiles, verbose: s.Verbose})
	if err != nil {
		return err
	}
	defer kill(transCmd)
	transEndB.Close()
	keyEndT.Close()
	s.closeListeners()
	s.log.Info("spawned", "role", RoleTransport, "pid", transCmd.Process.Pid)

	if err := brokerConn.Send(tConfig, cfg); err != nil {
		return err
	}

	// A role exiting is fatal: tear everything down.
	exits := make(chan error, 2)
	go func() { exits <- roleExit(RoleKey, keyCmd.Wait()) }()
	go func() { exits <- roleExit(RoleTransport, transCmd.Wait()) }()

	serveErr := make(chan error, 1)
	go func() {
		// The key's report comes first: the transport's report handler
		// then decides with both in hand.
		if err := s.keyStatus(keyStatus); err != nil {
			serveErr <- err
			return
		}
		serveErr <- ipc.Serve(brokerConn, s.table(), s.log)
	}()

	var err2 error
	select {
	case <-ctx.Done():
	case err2 = <-exits:
	case err2 = <-serveErr:
		if err2 == nil {
			err2 = ErrBrokerClosed
		}
		// A role that dies closes the broker socket first: name it.
		select {
		case err2 = <-exits:
		case <-time.After(RoleExitGrace):
		}
	}
	brokerConn.Close()
	// A policy refusal also surfaces as an IPC violation; report the
	// refusal itself.
	select {
	case err := <-s.refused:
		return err
	default:
	}
	return err2
}

// keyStatus reads the key role's one SandboxStatus and applies the policy.
func (s *Supervisor) keyStatus(c *ipc.Conn) error {
	var st SandboxStatus
	if _, err := c.Expect(tSandboxStatus, &st); err != nil {
		return fmt.Errorf("privsep: key sandbox status: %w", err)
	}
	return s.acceptStatus(RoleKey, st)
}

// acceptStatus checks that a report names the role whose socket carried
// it and holds it to the sandbox policy, recording a refusal for Run.
func (s *Supervisor) acceptStatus(role string, st SandboxStatus) error {
	if st.Role != role {
		return fmt.Errorf("privsep: %s role reported sandbox status as %q", role, st.Role)
	}
	if err := s.sandbox.check(st, s.log); err != nil {
		s.refused <- err
		return err
	}
	return nil
}

func kill(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Signal(syscall.SIGTERM)
	}
}

func (s *Supervisor) config() Config {
	cfg := Config{Scheme: s.scheme, Public: s.public, Kind: s.kind}
	for _, l := range s.listeners {
		cfg.Listeners = append(cfg.Listeners, l.spec)
	}
	return cfg
}

// chooseAuthorizer picks the account policy: root serves every account
// (UserAuthorizer), an unprivileged broker serves only its own
// (FileAuthorizer), which is the phase-2 behaviour the tests exercise.
func (s *Supervisor) chooseAuthorizer() {
	if os.Geteuid() == 0 {
		s.userLookup = &conn.UserAuthorizer{}
		s.authorize = s.userLookup
		return
	}
	u, _ := user.Current()
	cdir, _ := config.ConfigDir()
	s.authorize = &conn.FileAuthorizer{User: u.Username, Path: filepath.Join(cdir, config.AuthorizedFile), UID: os.Getuid()}
}

// table is the transport's permitted requests: its SandboxStatus once,
// and authorizations only after the policy accepted that report.
func (s *Supervisor) table() ipc.Table {
	t := ipc.Table{tAuthorize: &ipc.Entry{Handler: s.handleAuthorize}}
	t[tSandboxStatus] = &ipc.Entry{Flags: ipc.Permit | ipc.Once, Handler: func(_ *ipc.Conn, body []byte, _ *os.File) error {
		var st SandboxStatus
		if err := ipc.Decode(body, &st); err != nil {
			return err
		}
		if err := s.acceptStatus(RoleTransport, st); err != nil {
			return err
		}
		t.Permit(tAuthorize)
		return nil
	}}
	return t
}

// handleAuthorize authorizes a client and, on success, spawns its session
// as the account and replies with the transport's end of their socketpair.
// A refusal is a normal reply, not a fatal IPC error.
func (s *Supervisor) handleAuthorize(c *ipc.Conn, body []byte, _ *os.File) error {
	var req Authorize
	if err := ipc.Decode(body, &req); err != nil {
		return err
	}
	params, cred, err := s.account(req.User)
	if err != nil {
		s.log.Warn("refused", "user", req.User, "err", err)
		return c.Send(tAuthorizeNo, nil)
	}
	if err := s.authorize.Authorize(req.User, req.Scheme, req.Key); err != nil {
		s.log.Warn("refused", "user", req.User, "key", keyfile.Fingerprint(req.Scheme, req.Key), "err", err)
		return c.Send(tAuthorizeNo, nil)
	}
	transEnd, sessEnd, err := ipc.RawPair()
	if err != nil {
		return err
	}
	cmd, err := spawn(child{role: RoleSession, files: []*os.File{os.Stderr, sessEnd}, args: params.args(), cred: cred, verbose: s.Verbose})
	sessEnd.Close()
	if err != nil {
		transEnd.Close()
		return err
	}
	s.log.Debug("spawned", "role", RoleSession, "pid", cmd.Process.Pid, "user", req.User)
	go cmd.Wait() // reap
	err = c.SendFD(tAuthorizeOK, nil, transEnd)
	transEnd.Close()
	return err
}

// account resolves the session parameters and, in root mode, the
// credential to spawn the session with.
func (s *Supervisor) account(name string) (SessionParams, *syscall.Credential, error) {
	p := SessionParams{User: name, AcceptEnv: s.cfg.AcceptEnv, File: FilePolicy{ReadOnly: s.cfg.File.ReadOnly, Allow: s.cfg.File.Allow, Deny: s.cfg.File.Deny}, Forwarding: forwardingPolicy(s.cfg)}
	if os.Geteuid() != 0 {
		u, err := user.Current()
		if err != nil {
			return p, nil, err
		}
		if name != u.Username {
			return p, nil, fmt.Errorf("unprivileged server serves only %q", u.Username)
		}
		p.Home = u.HomeDir
		p.Shell = os.Getenv("SHELL")
		p.FileRoot = s.cfg.File.RootFor(u.HomeDir)
		return p, nil, nil
	}
	u, err := s.userLookup.User(name)
	if err != nil {
		return p, nil, err
	}
	cred, err := credentialFor(u)
	if err != nil {
		return p, nil, err
	}
	p.Home = u.HomeDir
	p.FileRoot = s.cfg.File.RootFor(u.HomeDir)
	// os/user exposes no login shell; a passwd lookup is deferred, so the
	// session falls back to /bin/sh (session.DefaultShell).
	return p, cred, nil
}

// args encodes the session parameters as the child's command line.
func (p SessionParams) args() []string {
	a := []string{"--" + FlagUser, p.User, "--" + FlagHome, p.Home}
	if p.Shell != "" {
		a = append(a, "--"+FlagShell, p.Shell)
	}
	for _, e := range p.AcceptEnv {
		a = append(a, "--"+FlagAcceptEnv, e)
	}
	if p.FileRoot != "" {
		a = append(a, "--"+FlagFileRoot, p.FileRoot)
	}
	if p.File.ReadOnly {
		a = append(a, "--"+FlagFileReadOnly)
	}
	for _, op := range p.File.Allow {
		a = append(a, "--"+FlagFileAllow, op)
	}
	for _, op := range p.File.Deny {
		a = append(a, "--"+FlagFileDeny, op)
	}
	if p.Forwarding.AllowLocal {
		a = append(a, "--"+FlagForwardLocal)
	}
	if p.Forwarding.AllowRemote {
		a = append(a, "--"+FlagForwardRemote)
	}
	if p.Forwarding.GatewayPorts {
		a = append(a, "--"+FlagForwardGateway)
	}
	return a
}

// credentialFor builds the uid, gid and supplementary groups of an account.
func credentialFor(u *user.User) (*syscall.Credential, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, err
	}
	gidStrs, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	groups := make([]uint32, 0, len(gidStrs))
	for _, g := range gidStrs {
		n, err := strconv.Atoi(g)
		if err != nil {
			return nil, err
		}
		groups = append(groups, uint32(n))
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}, nil
}

// hostLine is the URL an operator publishes for a listener (PLAN section
// 6), or "" for a unix socket.
func (s *Supervisor) hostLine(l boundListener) string {
	addr := l.addr
	if strings.HasPrefix(addr, tcp.SchemeUnix) {
		return ""
	}
	addr = strings.TrimPrefix(addr, tcp.SchemeTCP)
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
			if h, err := os.Hostname(); err == nil {
				host = h
			}
		}
		addr = net.JoinHostPort(host, port)
	}
	str, _ := l.protocol.String()
	q := url.Values{}
	q.Set(HostLineProto, str)
	q.Set(HostLineKey, base64.StdEncoding.EncodeToString(s.public))
	return HostLineScheme + "://" + addr + "/#" + q.Encode()
}

func framedTransport(name string) bool { return name == transport.NameQUIC }

// ErrRoleExited is a role process ending while the daemon runs; every
// role exit is fatal.
var ErrRoleExited = errors.New("privsep: role exited")

// ErrBrokerClosed is the broker socket closing with no role exit seen.
var ErrBrokerClosed = errors.New("privsep: broker connection closed")

// roleExit describes how a role process ended (exit status or signal).
func roleExit(role string, waitErr error) error {
	how := "exit status 0"
	if waitErr != nil {
		how = waitErr.Error()
	}
	return fmt.Errorf("%w: %s role exited: %s", ErrRoleExited, role, how)
}
