package main

// Flag names and policy strings of noisesh-keygen.
const (
	flagScheme        = "scheme"
	flagKind          = "kind"
	flagOut           = "out"
	flagComment       = "comment"
	flagKDFMemory     = "kdf-memory"
	flagKDFTime       = "kdf-time"
	flagPassFile      = "passphrase-file"
	flagPassFD        = "passphrase-fd"
	flagNoPass        = "no-passphrase"
	flagNewPassFile   = "new-passphrase-file"
	flagNewPassFD     = "new-passphrase-fd"
	flagNewNoPass     = "new-no-passphrase"
	flagName          = "name"
	flagKEM           = "kem"
	flagNIKE          = "nike"
	flagCipher        = "cipher"
	flagHash          = "hash"
	noFD              = -1
	maxPassphraseSize = 4096

	// defaultKeyPrefix is the file name prefix in $XDG_DATA_HOME/noisesh/keys
	// when --out is not given: id_<scheme in lower case>.
	defaultKeyPrefix = "id_"
	// defaultProtocolName names a protocol file when --name is not given.
	defaultProtocolName = "default"
	// protocolFileSuffix is appended to the protocol name for the default
	// path under $XDG_CONFIG_HOME/noisesh/protocols.
	protocolFileSuffix = ".toml"

	promptPassphrase = "Enter passphrase: "
	promptAgain      = "Enter same passphrase again: "
	promptOld        = "Enter old passphrase: "
	promptNew        = "Enter new passphrase: "
	ttyPath          = "/dev/tty"
)
