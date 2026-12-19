package main

// Policy strings of the client.
const (
	// optionSendEnv and optionStrictHostKeyChecking are the -o keys acted
	// on; everything else is accepted and ignored.
	optionSendEnv               = "SendEnv"
	optionStrictHostKeyChecking = "StrictHostKeyChecking"
	// optionIdentityAgent selects the agent socket: a path, or "none" to
	// use an on-disk identity file instead.
	optionIdentityAgent = "IdentityAgent"

	// defaultPolicy is StrictHostKeyChecking when -o does not set it: ssh's
	// default, which prompts on a terminal and refuses without one.
	defaultPolicy = "ask"

	// identityPrefix is the default key file name prefix in
	// ~/.noisesh/keys: id_<scheme in lower case>, as
	// noisesh-keygen writes it.
	identityPrefix = "id_"

	// ttyPath is where prompts go; stdin and stdout belong to the remote
	// command.
	ttyPath = "/dev/tty"
	// maxPassphraseTries bounds interactive passphrase prompts.
	maxPassphraseTries = 3
	// maxPassphraseSize bounds a passphrase read from a descriptor.
	maxPassphraseSize = 4096

	promptPassphrase = "Enter passphrase for %s: "
	promptHostKey    = "The authenticity of host %s cannot be established.\n%s key fingerprint is %s.\n"
	promptWords      = "words: %s\n"
	promptContinue   = "Are you sure you want to continue connecting (yes/no)? "
	answerYes        = "yes"
	// msgAllocatedPort reports the port the server chose for -R 0 (ssh's
	// wording).
	msgAllocatedPort = "Allocated port %d for remote forward"
	// msgRefused is printed when the server answers the handshake with
	// refused; the server gives no reason, so neither can we.
	msgRefused = "authentication refused by %s"
	// msgTCPLate follows the "last contact" banner on a session over the
	// tcp transport, which cannot roam.
	msgTCPLate = `This session is over TCP and cannot follow a network change: reconnect, or set transport = "quic" for this host.`
)

// Terminal defaults when a pty is forced (-tt) without a local terminal.
const (
	defaultCols = 80
	defaultRows = 24
	// optionControlMaster is the -o key for connection sharing.
	optionControlMaster = "ControlMaster"
)
