package privsep

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"testing"
)

func fixedAddrs(cidrs ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		var out []net.Addr
		for _, c := range cidrs {
			ip, n, err := net.ParseCIDR(c)
			if err != nil {
				panic(err)
			}
			n.IP = ip
			out = append(out, n)
		}
		return out, nil
	}
}

func lineHosts(t *testing.T, lines []string) []string {
	t.Helper()
	var out []string
	for _, l := range lines {
		u, err := url.Parse(l)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, u.Host)
	}
	return out
}

func TestHostLinesUnspecifiedListsDialableAddresses(t *testing.T) {
	addrs := fixedAddrs("127.0.0.1/8", "::1/128", "fe80::1/64", "192.0.2.7/24", "2001:db8::7/64", "169.254.3.4/16")
	want := []string{"192.0.2.7:49361", "[2001:db8::7]:49361"}
	for _, listen := range []string{"tcp:0.0.0.0:49361", "[::]:49361", "tcp:[::]:49361"} {
		lines := hostLines(listen, "Noise_XX", []byte("k"), addrs, func() (string, error) { return "unresolvable", nil })
		if got := lineHosts(t, lines); !slices.Equal(got, want) {
			t.Errorf("%s: hosts %v, want %v", listen, got, want)
		}
	}
}

func TestHostLinesUnspecifiedFallsBackToHostname(t *testing.T) {
	hostname := func() (string, error) { return "hbsd1", nil }
	for _, addrs := range []func() ([]net.Addr, error){
		fixedAddrs("127.0.0.1/8"),
		func() ([]net.Addr, error) { return nil, errors.New("no interfaces") },
	} {
		got := lineHosts(t, hostLines("0.0.0.0:7447", "Noise_XX", []byte("k"), addrs, hostname))
		if want := []string{"hbsd1:7447"}; !slices.Equal(got, want) {
			t.Errorf("hosts %v, want %v", got, want)
		}
	}
}

func TestHostLinesSpecificAddressIsKept(t *testing.T) {
	lines := hostLines("tcp:127.0.0.1:7447", "Noise_XX", []byte("k"), fixedAddrs("192.0.2.7/24"), nil)
	if got, want := lineHosts(t, lines), []string{"127.0.0.1:7447"}; !slices.Equal(got, want) {
		t.Fatalf("hosts %v, want %v", got, want)
	}
	u, _ := url.Parse(lines[0])
	q, err := url.ParseQuery(u.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get(HostLineProto) != "Noise_XX" || q.Get(HostLineKey) != "aw==" {
		t.Errorf("fragment %q", u.Fragment)
	}
}

func TestHostLinesUnixSocketHasNone(t *testing.T) {
	if lines := hostLines("unix:/run/noisesh.sock", "Noise_XX", []byte("k"), nil, nil); len(lines) != 0 {
		t.Errorf("unix socket host lines %v", lines)
	}
}
