package config

const (
	// AppDir is the directory name under each XDG base directory.
	AppDir = "noisesh"

	// File and directory names under the config directory.
	ClientConfigFile = "config.toml"
	ProtocolsDir     = "protocols"
	KnownHostsFile   = "known_hosts.toml"
	AuthorizedFile   = "authorized.toml"
	// KeysDir is under the data directory.
	KeysDir = "keys"

	// System-wide server locations.
	SystemConfigDir  = "/etc/noisesh"
	ServerConfigFile = "noiseshd.toml"
	HostKeyFile      = "host_key"

	// DefaultPort is 7447 and does not matter (PLAN D5): deployments
	// should pick a fresh random high port and noisesh-keygen host add
	// records whatever the operator chose.
	DefaultPort = 7447

	// XDG environment variables and their fallbacks relative to $HOME.
	envConfigHome      = "XDG_CONFIG_HOME"
	envDataHome        = "XDG_DATA_HOME"
	envRuntimeDir      = "XDG_RUNTIME_DIR"
	fallbackConfigHome = ".config"
	fallbackDataHome   = ".local/share"
)
