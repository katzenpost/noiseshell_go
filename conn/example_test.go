package conn_test

import (
	"context"
	"log"
	"os"
	"path/filepath"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

// Run one command on a server set up as in the README's quick start,
// using the same files noisesh reads under ~/.noisesh.
func ExampleDial() {
	ctx := context.Background()
	dir, err := config.Dir()
	if err != nil {
		log.Fatal(err)
	}

	// The [[host]] entry and the protocol file it names.
	cfg, err := config.LoadClient(filepath.Join(dir, config.ClientConfigFile))
	if err != nil {
		log.Fatal(err)
	}
	host := cfg.Resolve("myserver", 0)
	pf, err := config.LoadProtocolNamed(filepath.Join(dir, config.ProtocolsDir), host.Protocol)
	if err != nil {
		log.Fatal(err)
	}

	// The identity key, decrypted with its passphrase.
	f, err := keyfile.Load(filepath.Join(dir, config.KeysDir, "id_x448-ctidh1024-sntrup761-hqc256"))
	if err != nil {
		log.Fatal(err)
	}
	k, err := keyfile.Decrypt(f, []byte(os.Getenv("NOISESH_PASSPHRASE")))
	if err != nil {
		log.Fatal(err)
	}
	identity, err := agent.SoftKey(k)
	if err != nil {
		log.Fatal(err)
	}

	// Handshake, with the host key checked against known_hosts.toml.
	c, err := conn.Dial(ctx, conn.DialOptions{
		Registry:   all.Registry(),
		Host:       host,
		Protocol:   pf.Protocol,
		Identity:   identity,
		User:       "alice",
		KnownHosts: &conn.FileKnownHosts{Path: filepath.Join(dir, config.KnownHostsFile)},
		Policy:     conn.PolicyStrict,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	code, err := session.Run(ctx, c.Mux,
		session.Request{Command: "uname -a"},
		session.Stdio{Stdout: os.Stdout, Stderr: os.Stderr}, nil)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("exit status %d", code)
}
