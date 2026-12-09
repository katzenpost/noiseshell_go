package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/katzenpost/noiseshell_go/config"
	"github.com/katzenpost/noiseshell_go/conn"
	"github.com/katzenpost/noiseshell_go/master"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/sshcompat"
	"github.com/katzenpost/noiseshell_go/transport/all"
)

// target is everything a connection needs, resolved from the command line
// and the config files before anything is dialed: the exec path and the
// file subcommand share it.
type target struct {
	inv        *sshcompat.Invocation
	log        *slog.Logger
	cfgDir     string
	host       config.Host
	proto      protocol.Instance
	remoteUser string
	identity   noise.StaticKey
	closeID    func()
	policy     conn.HostKeyPolicy
	// sockPath is the connection master socket for this tuple, or "" when
	// sharing is off.
	sockPath string
}

// prepare resolves the destination, protocol, identity (agent or key
// file) and host key policy. Call close when done.
func prepare(inv *sshcompat.Invocation, stderr io.Writer) (*target, error) {
	t := &target{inv: inv, log: newLogger(stderr, inv), closeID: func() {}}
	cfgDir, err := config.ConfigDir()
	if err != nil {
		return nil, err
	}
	t.cfgDir = cfgDir
	cfgPath := inv.ConfigFile
	if cfgPath == "" {
		cfgPath = filepath.Join(cfgDir, config.ClientConfigFile)
	}
	cfg, err := config.LoadClient(cfgPath)
	if errors.Is(err, os.ErrNotExist) && inv.ConfigFile == "" {
		cfg = &config.Client{}
	} else if err != nil {
		return nil, err
	}
	t.host = cfg.Resolve(inv.Host, inv.Port)
	if t.host.Protocol == "" {
		return nil, fmt.Errorf("%s: %w", inv.Host, errNoProtocol)
	}
	pf, err := config.LoadProtocolNamed(filepath.Join(cfgDir, config.ProtocolsDir), t.host.Protocol)
	if err != nil {
		return nil, err
	}
	t.proto = pf.Protocol
	t.remoteUser = inv.User
	if t.remoteUser == "" {
		t.remoteUser = t.host.User
	}
	if t.remoteUser == "" {
		t.remoteUser = localUser()
	}
	knownHostsPath := filepath.Join(cfgDir, config.KnownHostsFile)
	agentKey, agentClose, agentFP, err := agentIdentity(inv, t.proto, t.host.Address, t.host.Identity, knownHostsPath)
	if err != nil {
		return nil, err
	}
	if agentKey != nil {
		t.identity = agentKey
		t.closeID = func() { agentClose() }
		t.log.Debug("identity", "agent", agentFP)
	} else {
		paths, err := identityPaths(inv.Identities, t.host.Identity, t.proto.Scheme())
		if err != nil {
			return nil, err
		}
		id, idPath, err := loadIdentity(paths, t.proto.Scheme(), inv.PassphraseFD)
		if err != nil {
			return nil, err
		}
		t.identity = id
		t.log.Debug("identity", "file", idPath)
	}
	policyName := defaultPolicy
	if v := inv.OptionValues(optionStrictHostKeyChecking); len(v) > 0 {
		policyName = v[len(v)-1]
	}
	if t.policy, err = conn.ParsePolicy(policyName); err != nil {
		return nil, err
	}
	share, err := controlMaster(inv)
	if err != nil {
		return nil, err
	}
	if share {
		if runtimeDir, err := config.RuntimeDir(); err == nil {
			protoStr, _ := t.proto.String()
			t.sockPath = master.SocketPath(runtimeDir, t.host.Address, t.remoteUser, protoStr)
		} else {
			t.log.Debug("connection sharing off", "reason", err)
		}
	}
	return t, nil
}

// close releases the identity (the agent connection).
func (t *target) close() { t.closeID() }

// dial connects and authenticates.
func (t *target) dial(ctx context.Context) (*conn.Client, error) {
	return conn.Dial(ctx, conn.DialOptions{
		Registry:   all.Registry(),
		Host:       t.host,
		Protocol:   t.proto,
		Identity:   t.identity,
		User:       t.remoteUser,
		KnownHosts: &conn.FileKnownHosts{Path: filepath.Join(t.cfgDir, config.KnownHostsFile)},
		Policy:     t.policy,
		Confirm:    confirmHostKey(),
		Log:        t.log,
	})
}

// masterClient connects to a running master for this tuple, or returns
// nil when there is none (ErrNoMaster) or sharing is off.
func (t *target) masterClient() *master.Client {
	if t.sockPath == "" {
		return nil
	}
	mc, err := master.Connect(t.sockPath)
	if err != nil {
		if !errors.Is(err, master.ErrNoMaster) {
			t.log.Warn("connection master unusable; connecting directly", "err", err)
		}
		return nil
	}
	t.log.Debug("using connection master", "socket", t.sockPath)
	return mc
}
