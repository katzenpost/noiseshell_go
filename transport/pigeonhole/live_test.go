//go:build pigeonhole

package pigeonhole

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// EnvLiveDaemon names a running kpclientd's unix socket; set, the live
// test mints a voucher, redeems it and moves a few boxes through the real
// mixnet (many minutes).
const EnvLiveDaemon = "NOISESH_TEST_KPCLIENTD"

// liveTimeout bounds the live test: a handful of mixnet round trips of
// about half a minute each, with room for replica epochs.
const liveTimeout = 30 * time.Minute

func TestLiveKPClientd(t *testing.T) {
	sock := os.Getenv(EnvLiveDaemon)
	if sock == "" {
		t.Skipf("%s unset", EnvLiveDaemon)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), liveTimeout)
	defer cancel()
	server, err := Open(transport.Options{Daemon: sock, StateDir: filepath.Join(dir, "server")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	l, err := server.Listen(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	v, err := server.MintVoucher(ctx, "live", "client")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("voucher check %s", VoucherCheck(v))
	file := filepath.Join(dir, "voucher")
	if err := os.WriteFile(file, []byte(FormatVoucherCode(v)), StateFileMode); err != nil {
		t.Fatal(err)
	}
	client, err := Open(transport.Options{Daemon: sock, StateDir: filepath.Join(dir, "client"), VoucherFile: file})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cc, err := client.Dial(ctx, AddrScheme+"live")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	msg := []byte("over the mixnet")
	go cc.Write(msg)
	sc, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if got := readN(t, sc, len(msg)); got != string(msg) {
		t.Fatalf("%q", got)
	}
	go sc.Write(msg)
	if got := readN(t, cc, len(msg)); got != string(msg) {
		t.Fatalf("reply %q", got)
	}
}
