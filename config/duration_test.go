package config

import (
	"strings"
	"testing"
	"time"
)

func TestIdleTimeout(t *testing.T) {
	const srv = `
[[listener]]
transport    = "quic"
listen       = "127.0.0.1:7447"
protocol     = "pq.toml"
idle_timeout = "%s"
`
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"90m", 90 * time.Minute},
		{"720h", 720 * time.Hour},
		{"30d", 30 * 24 * time.Hour},
		{"1h30m", 90 * time.Minute},
	} {
		s, err := DecodeServer(strings.NewReader(strings.Replace(srv, "%s", tc.in, 1)))
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if got := s.Listeners[0].TransportOptions().IdleTimeout; got != tc.want {
			t.Errorf("%s: listener idle timeout %v, want %v", tc.in, got, tc.want)
		}
	}
	for _, in := range []string{"-1h", "soon", "1.5d", "-3d", "d"} {
		// The decoder reports the value's line but does not wrap the error.
		if _, err := DecodeServer(strings.NewReader(strings.Replace(srv, "%s", in, 1))); err == nil || !strings.Contains(err.Error(), ErrDuration.Error()) {
			t.Errorf("%s: err %v, want ErrDuration's", in, err)
		}
	}

	s, err := DecodeServer(strings.NewReader(exampleServer))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Listeners[0].IdleTimeout; got != 0 {
		t.Errorf("unset listener idle timeout %v, want 0 (the transport's default)", got)
	}

	c, err := DecodeClient(strings.NewReader(`
[[host]]
name         = "laptop"
address      = "example.net:7447"
idle_timeout = "7d"
`))
	if err != nil {
		t.Fatal(err)
	}
	h := c.Resolve("laptop", 0)
	if got := h.TransportOptions().IdleTimeout; got != 7*24*time.Hour {
		t.Errorf("host idle timeout %v, want 168h", got)
	}
}
