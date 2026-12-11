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
	flagVisual        = "visual"
	flagKEM           = "kem"
	flagNIKE          = "nike"
	flagCipher        = "cipher"
	flagHash          = "hash"
	noFD              = -1
	maxPassphraseSize = 4096
	// maxHostLineSize bounds a host line read from stdin; the largest
	// (a Classic McEliece key) is about 2 MB.
	maxHostLineSize = 8 << 20

	// defaultKeyPrefix is the file name prefix in ~/.noisesh/keys
	// when --out is not given: id_<scheme in lower case>.
	defaultKeyPrefix = "id_"
	// defaultProtocolName names a protocol file when --name is not given.
	defaultProtocolName = "default"
	// protocolFileSuffix is appended to the protocol name for the default
	// path under ~/.noisesh/protocols.
	protocolFileSuffix = ".toml"

	promptPassphrase = "Enter passphrase: "
	promptAgain      = "Enter same passphrase again: "
	promptOld        = "Enter old passphrase: "
	promptNew        = "Enter new passphrase: "
	ttyPath          = "/dev/tty"
)
