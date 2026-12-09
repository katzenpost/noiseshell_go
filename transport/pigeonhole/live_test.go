package pigeonhole

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/transport"
)

// EnvLiveDaemon names a running kpclientd's unix socket; set, the live
// test dials it and moves a few boxes through the real mixnet (minutes).
const EnvLiveDaemon = "NOISESH_TEST_KPCLIENTD"

func TestLiveKPClientd(t *testing.T) {
	sock := os.Getenv(EnvLiveDaemon)
	if sock == "" {
		t.Skipf("%s unset", EnvLiveDaemon)
	}
	dir := t.TempDir()
	server, err := New(transport.Options{Daemon: sock, StateDir: dir + "/server"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.(*Transport).Close()
	client, err := New(transport.Options{Daemon: sock, StateDir: dir + "/client"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.(*Transport).Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	l, err := server.Listen(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Logf("address %s", l.Addr())
	accepted := make(chan transport.Conn, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- c
	}()
	cc, err := client.Dial(ctx, l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	sc := <-accepted
	defer sc.Close()
	msg := []byte("over the mixnet")
	go cc.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil || string(got) != string(msg) {
		t.Fatalf("%q %v", got, err)
	}
	go sc.Write(msg)
	if _, err := io.ReadFull(cc, got); err != nil || string(got) != string(msg) {
		t.Fatalf("reply %q %v", got, err)
	}
}
