package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/sshcompat"
)

// agentIdentity returns a noise static key backed by noisesh-agent, or nil
// when the agent should not or cannot be used so the caller falls back to
// an on-disk identity file. -o IdentityAgent=none disables it; =path names
// a socket; otherwise the default socket is used when it exists. An agent
// identity is chosen by matching -i (a private or public key file, by
// fingerprint, ssh semantics) when given, else the first identity whose
// scheme is the protocol's. The returned close func is called once the
// handshake is done.
func agentIdentity(inv *sshcompat.Invocation, proto protocol.Instance, hostAddr, hostIdentity, knownHostsPath string) (key noise.StaticKey, closeFn func() error, fp string, err error) {
	sock := agentSocket(inv)
	if sock == "" {
		return nil, nil, "", nil
	}
	c, err := agent.Dial(sock)
	if err != nil {
		if errors.Is(err, agent.ErrNoAgent) {
			return nil, nil, "", nil
		}
		return nil, nil, "", err
	}
	ids, err := c.List()
	if err != nil {
		c.Close()
		return nil, nil, "", err
	}
	want := wantedFingerprints(append(append([]string{}, inv.Identities...), hostIdentity))
	info, ok := pickIdentity(ids, proto.Scheme(), want)
	if !ok {
		c.Close()
		return nil, nil, "", nil // no match: fall back to a key file
	}
	b := agent.Binding{}
	if ph, err := noise.Prologue(proto, nil); err == nil {
		b.ProtocolHash = ph
	}
	kh := &conn.FileKnownHosts{Path: knownHostsPath}
	if e, err := kh.Lookup(hostAddr); err == nil && e != nil {
		b.PeerStatic = e.Key
	}
	return c.StaticKey(info, hostAddr, b), c.Close, info.Fingerprint, nil
}

// agentSocket resolves the agent socket from -o IdentityAgent, or the
// default when it exists, or "" to not use an agent.
func agentSocket(inv *sshcompat.Invocation) string {
	if v := inv.OptionValues(optionIdentityAgent); len(v) > 0 {
		last := v[len(v)-1]
		if strings.EqualFold(last, "none") {
			return ""
		}
		return expandTilde(last)
	}
	path, err := agent.SocketPath()
	if err != nil {
		return ""
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// wantedFingerprints maps -i files (and the host entry's identity) to the
// fingerprints they name, loading a private or public key file.
func wantedFingerprints(paths []string) []string {
	var fps []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fp, ok := fingerprintOf(p); ok {
			fps = append(fps, fp)
		}
	}
	return fps
}

// fingerprintOf reads a private or public key file and returns its
// fingerprint.
func fingerprintOf(path string) (string, bool) {
	if f, err := keyfile.Load(path); err == nil {
		return f.Fingerprint(), true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	// Only the fingerprint is needed, the same for either reading of an
	// ambiguous scheme name.
	if pubs, err := keyfile.ParsePublicPEMAnyKind(b); err == nil {
		return keyfile.Fingerprint(pubs[0].Scheme, pubs[0].Public), true
	}
	return "", false
}

// pickIdentity chooses an agent identity: one whose fingerprint is wanted
// (when -i named resolvable keys) and whose scheme matches, else the first
// of the matching scheme.
func pickIdentity(ids []agent.IdentityInfo, scheme string, want []string) (agent.IdentityInfo, bool) {
	for _, fp := range want {
		for _, id := range ids {
			if id.Fingerprint == fp && strings.EqualFold(id.Scheme, scheme) {
				return id, true
			}
		}
	}
	if len(want) > 0 {
		return agent.IdentityInfo{}, false // -i named a key not in the agent
	}
	for _, id := range ids {
		if strings.EqualFold(id.Scheme, scheme) {
			return id, true
		}
	}
	return agent.IdentityInfo{}, false
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
