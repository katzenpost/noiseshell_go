//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/hash"
	"github.com/katzenpost/katzenpost/client/localnet"
	"github.com/katzenpost/katzenpost/client/thin"
	"github.com/katzenpost/katzenpost/pigeonservice/common"
	"github.com/katzenpost/katzenpost/pigeonservice/discovery"
	"github.com/katzenpost/katzenpost/pigeonservice/voucher_router"

	"github.com/katzenpost/noiseshell_go/transport"
)

// The opt-in live tests run noiseshd's service and a noisesh client
// through real thin clients and a real kpclientd: the Noise handshake and
// a channel echo over a framework session reached by service id
// (docs/pigeonhole.md, Testing).
const (
	// EnvLiveDaemon names a running kpclientd's socket ("unix:path",
	// "tcp:host:port" or a path) on a mixnet whose service nodes run
	// katzenpost's voucher router and service directory plugins, such as
	// the docker testnet. Many minutes.
	EnvLiveDaemon = "NOISESH_TEST_KPCLIENTD"
	// EnvLocalnet, set to 1, builds katzenpost's localnet in the test
	// process (client/localnet: a real client daemon, courier and storage
	// replicas, the voucher router and service directory as plugins), as
	// pigeonhole_protocols' interop suite does. A few minutes, most of it
	// CTIDH keys.
	EnvLocalnet = "NOISESH_TEST_LOCALNET"

	liveTimeout     = 45 * time.Minute
	localnetTimeout = 20 * time.Minute
	// localnetPoll is the poll interval on localnet, which answers at
	// once (pigeonhole_protocols' interop suite uses the same).
	localnetPoll = 200 * time.Millisecond
	// localnetReplicas is how many storage replicas localnet runs.
	localnetReplicas = 3
	// keepAliveCapability, keepAliveInterval: an echo through localnet's
	// gateway, which sends nothing on an idle link (the daemon drops a
	// link silent for 15 s), as the interop suite keeps its links up.
	keepAliveCapability = "keepalive"
	keepAliveInterval   = 5 * time.Second
	liveEchoBytes       = 3000
)

func TestLiveKPClientd(t *testing.T) {
	sock := os.Getenv(EnvLiveDaemon)
	if sock == "" {
		t.Skipf("%s unset", EnvLiveDaemon)
	}
	runLive(t, sock, common.DefaultPollInterval, liveTimeout)
}

func TestLocalnet(t *testing.T) {
	if os.Getenv(EnvLocalnet) != "1" {
		t.Skipf("%s unset: builds katzenpost's localnet, minutes", EnvLocalnet)
	}
	n := localnet.New(t)
	n.AddStorage(localnetReplicas)
	routerKey, dirKey := pluginKey(t), pluginKey(t)
	var r *voucher_router.Router
	var d *discovery.Directory
	var ready sync.WaitGroup
	ready.Add(1)
	n.AddHandler(voucher_router.RouterCapability, common.PluginParams(routerKey), func(p []byte) []byte {
		ready.Wait()
		return r.Handle(p)
	})
	n.AddHandler(discovery.DirectoryCapability, common.PluginParams(dirKey), func(p []byte) []byte {
		ready.Wait()
		return d.Handle(p)
	})
	n.AddHandler(keepAliveCapability, nil, bytes.Clone)
	n.Start()
	keepAlive(t, n.ThinClient())
	var err error
	r, err = voucher_router.New(voucher_router.Config{
		Key: routerKey, DBPath: filepath.Join(t.TempDir(), "router.db"),
		PollInterval: localnetPoll, Retention: time.Hour, Log: n.Log.GetLogger("router"),
	}, common.NewThinPigeonhole(n.ThinClient()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	d, err = discovery.New(discovery.Config{
		Key: dirKey, DBPath: filepath.Join(t.TempDir(), "directory.db"),
		RefreshInterval: time.Hour, Log: n.Log.GetLogger("directory"),
	}, common.NewThinPigeonhole(n.ThinClient()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	ready.Done()
	t.Logf("localnet in %s", n.Dir())
	runLive(t, filepath.Join(n.Dir(), "kpclientd.sock"), localnetPoll, localnetTimeout)
}

// runLive starts a service and a client on the kpclientd at daemon, each
// with its own thin client as noiseshd and noisesh have, waits until a
// directory lists the service with a router, and runs the Noise echo.
func runLive(t *testing.T, daemon string, poll, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	server, err := Open(transport.Options{Daemon: daemon, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.poll = poll
	l, err := server.Listen(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Logf("service %s", l.Addr())
	ph, err := server.backend()
	if err != nil {
		t.Fatal(err)
	}
	waitListed(t, ctx, ph, l.(*Listener).ID(), poll)
	client, err := Open(transport.Options{Daemon: daemon})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.poll = poll
	start := time.Now()
	noiseEcho(t, ctx, l, client, liveEchoBytes)
	t.Logf("dial, handshake and a %d-byte echo in %v", liveEchoBytes, time.Since(start))
}

// waitListed waits until some directory lists the service with a router.
func waitListed(t *testing.T, ctx context.Context, ph common.Pigeonhole, id common.ServiceID, poll time.Duration) {
	t.Helper()
	dir, err := discovery.NewAll(ph, nil, poll)
	if err != nil {
		t.Fatal(err)
	}
	for {
		if d, err := dir.Lookup(ctx, id); err == nil && len(d.Routers) > 0 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no directory lists service %x with a router", id[:8])
		case <-time.After(poll):
		}
	}
}

// keepAlive echoes through localnet's gateway until the test ends.
func keepAlive(t *testing.T, c *thin.ThinClient) {
	svc, err := c.GetService(keepAliveCapability)
	if err != nil {
		t.Fatal(err)
	}
	node := hash.Sum256(svc.MixDescriptor.IdentityKey)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			echo, stop := context.WithTimeout(ctx, 2*keepAliveInterval)
			_, _ = c.BlockingSendMessage(echo, []byte(keepAliveCapability), &node, svc.RecipientQueueID)
			stop()
			select {
			case <-ctx.Done():
				return
			case <-time.After(keepAliveInterval):
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}
