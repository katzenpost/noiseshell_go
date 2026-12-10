package sshcompat

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRsyncInvocation(t *testing.T) {
	// rsync -av user@host:/src/ /dst runs:
	// ssh -l user host rsync --server --sender -vlogDtpre.iLsfxCIvu . /src/
	args := []string{"-l", "user", "host", "rsync", "--server", "--sender", "-vlogDtpre.iLsfxCIvu", ".", "/src/"}
	inv, err := Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	want := &Invocation{PassphraseFD: NoFD, User: "user", Host: "host", Command: "rsync --server --sender -vlogDtpre.iLsfxCIvu . /src/"}
	if !reflect.DeepEqual(inv, want) {
		t.Fatalf("got %+v\nwant %+v", inv, want)
	}
}

func TestGitInvocation(t *testing.T) {
	// git clone ssh://user@host:2222/x runs (after the shell resolves the
	// quoting) ssh -p 2222 -o SendEnv=GIT_PROTOCOL user@host "git-upload-pack '/x'".
	args := []string{"-p", "2222", "-o", "SendEnv=GIT_PROTOCOL", "user@host", "git-upload-pack '/x'"}
	inv, err := Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	want := &Invocation{PassphraseFD: NoFD,
		User:    "user",
		Host:    "host",
		Port:    2222,
		Options: []Option{{Key: "SendEnv", Value: "GIT_PROTOCOL"}},
		Command: "git-upload-pack '/x'",
	}
	if !reflect.DeepEqual(inv, want) {
		t.Fatalf("got %+v\nwant %+v", inv, want)
	}
	if got := inv.OptionValues("sendenv"); len(got) != 1 || got[0] != "GIT_PROTOCOL" {
		t.Fatalf("OptionValues %v", got)
	}
}

func TestGitProbe(t *testing.T) {
	// git's variant detection: <prog> -G [-p port] [-4|-6] host, exit 0.
	inv, err := Parse([]string{"-G", "-p", "2222", "-4", "host"})
	if err != nil {
		t.Fatal(err)
	}
	if !inv.PrintConfig || inv.Port != 2222 || !inv.IPv4 || inv.Command != "" {
		t.Fatalf("%+v", inv)
	}
	var buf bytes.Buffer
	if err := inv.WriteConfig(&buf, "me", 7447); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"user me\n", "hostname host\n", "port 2222\n", "addressfamily inet\n", "requesttty auto\n", "remotecommand none\n"} {
		if !strings.Contains(buf.String(), line) {
			t.Errorf("missing %q in\n%s", line, buf.String())
		}
	}
}

func TestClustersAndAttachedValues(t *testing.T) {
	inv, err := Parse([]string{"-vvTq", "-p2222", "-luser", "-tt", "-ia", "-i", "b", "-oBatchMode=yes", "-o", "StrictHostKeyChecking no", "host"})
	if err != nil {
		t.Fatal(err)
	}
	want := &Invocation{PassphraseFD: NoFD,
		User: "user", Host: "host", Port: 2222,
		Verbose: 2, NoPTY: true, Quiet: true, ForceTTY: 2,
		Identities: []string{"a", "b"},
		Options:    []Option{{"BatchMode", "yes"}, {"StrictHostKeyChecking", "no"}},
	}
	if !reflect.DeepEqual(inv, want) {
		t.Fatalf("got %+v\nwant %+v", inv, want)
	}
}

func TestDashLWinsOverUserAt(t *testing.T) {
	inv, err := Parse([]string{"-l", "a", "b@host"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.User != "a" || inv.Host != "host" {
		t.Fatalf("%+v", inv)
	}
	inv, err = Parse([]string{"x@y@host"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.User != "x@y" || inv.Host != "host" {
		t.Fatalf("split on last @: %+v", inv)
	}
}

func TestOtherFlags(t *testing.T) {
	inv, err := Parse([]string{"-W", "h:1", "-J", "jump", "-s", "-N", "-n", "-F", "cfg", "-E", "log", "-6", "host", "sftp"})
	if err != nil {
		t.Fatal(err)
	}
	want := &Invocation{PassphraseFD: NoFD, Host: "host", StdioForward: "h:1", JumpHosts: "jump", Subsystem: true, NoCommand: true,
		StdinNull: true, ConfigFile: "cfg", LogFile: "log", IPv6: true, Command: "sftp"}
	if !reflect.DeepEqual(inv, want) {
		t.Fatalf("got %+v\nwant %+v", inv, want)
	}
}

func TestIgnoredFlags(t *testing.T) {
	// scp and sftp pass hard-coded options that must not break us.
	inv, err := Parse([]string{"-x", "-oForwardAgent=no", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes", "-A", "-L", "8080:localhost:80", "-D1080", "host"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-x", "-A"}
	if !reflect.DeepEqual(inv.Ignored, want) {
		t.Fatalf("ignored %v want %v", inv.Ignored, want)
	}
	if len(inv.LocalForwards) != 1 || len(inv.DynamicForwards) != 1 {
		t.Fatalf("forwards %v %v", inv.LocalForwards, inv.DynamicForwards)
	}
	if len(inv.Options) != 3 {
		t.Fatalf("options %v", inv.Options)
	}
}

func TestVerbosityCaps(t *testing.T) {
	inv, err := Parse([]string{"-vvvvv", "-ttt", "host"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Verbose != MaxVerbose || inv.ForceTTY != MaxForceTTY {
		t.Fatalf("%+v", inv)
	}
}

func TestEndOfOptionsAndVersion(t *testing.T) {
	inv, err := Parse([]string{"-v", "--", "-weird-host", "cmd"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Host != "-weird-host" || inv.Command != "cmd" {
		t.Fatalf("%+v", inv)
	}
	for _, args := range [][]string{{"--version"}, {"-V"}} {
		inv, err := Parse(args)
		if err != nil || !inv.Version {
			t.Fatalf("%v: %+v %v", args, inv, err)
		}
	}
	for _, args := range [][]string{{"--help"}, {"-h"}} {
		inv, err := Parse(args)
		if err != nil || !inv.Help {
			t.Fatalf("%v: %+v %v", args, inv, err)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"no destination":  {"-v"},
		"missing arg":     {"-p"},
		"bad port":        {"-p", "70000", "host"},
		"zero port":       {"-p", "0", "host"},
		"unknown option":  {"-z", "host"},
		"unknown letter":  {"-%", "host"},
		"leading dash":    {"-G", "-host"},
		"empty user":      {"@host"},
		"empty host":      {"user@"},
		"missing -o arg":  {"-o"},
		"command no host": {},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(args)
			if !errors.Is(err, ErrUsage) {
				t.Fatalf("args %v: want ErrUsage, got %v", args, err)
			}
		})
	}
}

func TestPassphraseFD(t *testing.T) {
	inv, err := Parse([]string{"--passphrase-fd", "3", "-p", "22", "host", "cmd"})
	if err != nil || inv.PassphraseFD != 3 || inv.Port != 22 || inv.Host != "host" || inv.Command != "cmd" {
		t.Fatalf("%+v %v", inv, err)
	}
	inv, err = Parse([]string{"--passphrase-fd=4", "host"})
	if err != nil || inv.PassphraseFD != 4 {
		t.Fatalf("%+v %v", inv, err)
	}
	if inv, _ := Parse([]string{"host"}); inv.PassphraseFD != NoFD {
		t.Fatal("default")
	}
	for _, bad := range [][]string{{"--passphrase-fd"}, {"--passphrase-fd=x", "host"}, {"--passphrase-fd", "-1", "host"}} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestForwardFlags(t *testing.T) {
	inv, err := Parse([]string{"-N", "-L", "8080:localhost:80", "-R0:localhost:22", "-D", "1080", "-L", "[::1]:9000:db:5432", "srv"})
	if err != nil {
		t.Fatal(err)
	}
	if !inv.NoCommand || len(inv.LocalForwards) != 2 || inv.LocalForwards[1] != "[::1]:9000:db:5432" || len(inv.RemoteForwards) != 1 || inv.RemoteForwards[0] != "0:localhost:22" || len(inv.DynamicForwards) != 1 || inv.DynamicForwards[0] != "1080" {
		t.Fatalf("%+v", inv)
	}
	var b strings.Builder
	if err := inv.WriteConfig(&b, "u", 7447); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"localforward 8080:localhost:80\n", "localforward [::1]:9000:db:5432\n", "remoteforward 0:localhost:22\n", "dynamicforward 1080\n"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("-G output lacks %q:\n%s", want, b.String())
		}
	}
}

func TestPredict(t *testing.T) {
	inv, err := Parse([]string{"--predict", "always", "-t", "host"})
	if err != nil || inv.Predict != "always" || inv.Host != "host" || inv.ForceTTY != 1 {
		t.Fatalf("%+v %v", inv, err)
	}
	inv, err = Parse([]string{"--predict=never", "host", "--predict=x"})
	if err != nil || inv.Predict != "never" || inv.Command != "--predict=x" {
		t.Fatalf("%+v %v", inv, err)
	}
	if _, err := Parse([]string{"--predict"}); err == nil {
		t.Fatal("--predict without a mode accepted")
	}
}
