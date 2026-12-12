package config

import "os"

const (
	// AppDir is the directory name under XDG_RUNTIME_DIR.
	AppDir = "noisesh"

	// HomeDirName is the per-user directory under $HOME, like ~/.ssh:
	// client config, protocol files, known hosts, authorized keys and key
	// files all live there. EnvHome overrides its location.
	HomeDirName = ".noisesh"
	EnvHome     = "NOISESH_HOME"

	// File and directory names under the noisesh home directory.
	ClientConfigFile = "config.toml"
	KnownHostsFile   = "known_hosts.toml"
	AuthorizedFile   = "authorized.toml"
	// AuthorizedDir, under SystemConfigDir, holds the operator's per-user
	// authorized files, <user>.toml, consulted before the user's own.
	AuthorizedDir = "authorized.d"
	// KeysDir holds identity key files.
	KeysDir = "keys"

	// DefaultSystemConfigDir is SystemConfigDir unless the build overrides it.
	DefaultSystemConfigDir = "/etc/noisesh"
	// System-wide server file names under SystemConfigDir.
	ServerConfigFile = "noiseshd.toml"
	HostKeyFile      = "host_key"

	// DefaultPort is 7447 and does not matter (PLAN D5): deployments
	// should pick a fresh random high port and noisesh-keygen host add
	// records whatever the operator chose.
	DefaultPort = 7447

	envRuntimeDir = "XDG_RUNTIME_DIR"
	// runtimeFallbackPrefix names $TMPDIR/noisesh-<uid>, the runtime
	// directory when XDG_RUNTIME_DIR is unset.
	runtimeFallbackPrefix = "noisesh-"

	// ProtocolFileSuffix is appended to a protocol name for its file in
	// the noisesh home directory (ProtocolPath).
	ProtocolFileSuffix = ".toml"
	// PrivateFileMode is used for known_hosts and authorized files, DirMode
	// for directories created for them.
	PrivateFileMode os.FileMode = 0o600
	DirMode         os.FileMode = 0o700
	// tempPattern names the uniquely created file written beside the
	// target before rename (os.CreateTemp pattern, after the base name).
	tempPattern = ".*.tmp"
	// lockSuffix names the lock file beside known_hosts that serialises
	// its load-modify-save updates across processes.
	lockSuffix = ".lock"
)

// DefaultFileRoot is the [file] root when none is configured: the
// account's home directory.
const DefaultFileRoot = "~"

// Forwarding defaults (sshd: AllowTcpForwarding yes, GatewayPorts no).
const (
	DefaultForwardingAllowLocal   = true
	DefaultForwardingAllowRemote  = true
	DefaultForwardingGatewayPorts = false
)

// DefaultAcceptEnv is the env allowlist when accept_env is absent:
// GIT_PROTOCOL, which git sends with -o SendEnv=GIT_PROTOCOL.
var DefaultAcceptEnv = []string{"GIT_PROTOCOL"}

// SystemConfigDir is the system-wide server directory: noiseshd's default
// --config, host key and protocols live here, and the operator's
// authorized.d. It is a variable so a packager can set it at link time
// for a platform whose local configuration is elsewhere (FreeBSD ports:
// /usr/local/etc/noisesh):
//
//	go build -ldflags "-X github.com/katzenpost/noiseshell_go/config.SystemConfigDir=/usr/local/etc/noisesh"
//
// The Makefile's SYSCONFDIR does that.
var SystemConfigDir = DefaultSystemConfigDir

// Server sandbox policies (noiseshd.toml "sandbox").
const (
	// SandboxRequired refuses to run unless every sandboxed role reports
	// full confinement, or a partial one the operator acknowledged in
	// sandbox_allow_partial.
	SandboxRequired = "required"
	// SandboxBestEffort logs what each role reports and runs regardless.
	SandboxBestEffort = "best-effort"
	// DefaultSandbox is the policy when the key is absent.
	DefaultSandbox = SandboxRequired
)
