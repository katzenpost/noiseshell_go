package osc7577

import (
	"errors"
	"strings"
	"testing"
)

// specToken is the token of the specification's examples (revision 0.6).
const specToken = "dummy-token-replace-me"

const (
	specPID  = 74877
	specTime = 1795543200
	esc      = "\x1b]7577;"
	st       = "\x1b\\"
)

func TestSpecVectors(t *testing.T) {
	cases := []struct {
		name string
		got  func() (string, error)
		body string
		mac  string
	}{
		{
			name: "clear",
			got:  func() (string, error) { return Clear(specToken, specPID, specTime) },
			body: "pid=74877:time=1795543200:clear=1",
			mac:  "c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93",
		},
		{
			name: "lazygit",
			got: func() (string, error) {
				return Report(specToken, specPID, specTime, []string{"lazygit"}, "/home/user/src/project")
			},
			body: "pid=74877:time=1795543200:argv=bGF6eWdpdA==:cwd=L2hvbWUvdXNlci9zcmMvcHJvamVjdA==",
			mac:  "35cb909805c380336efd3689a125acc774a9dec8422a1d21492ebec06ca758e1",
		},
		{
			name: "wrapper",
			got: func() (string, error) {
				return Report(specToken, 90412, specTime, []string{"resume-wrap", "ssh", "devbox"}, "")
			},
			body: "pid=90412:time=1795543200:argv=cmVzdW1lLXdyYXA=,c3No,ZGV2Ym94",
			mac:  "e76149d0ba54a83570ffab0583867dacdfa23928ba9d18604f0badea88b62b65",
		},
	}
	for _, c := range cases {
		got, err := c.got()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if want := esc + c.body + ":mac=" + c.mac + st; got != want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, want)
		}
	}
}

func TestReportRejects(t *testing.T) {
	cases := []struct {
		name  string
		token string
		argv  []string
		cwd   string
		want  error
	}{
		{"no argv", specToken, nil, "", ErrArgv},
		{"empty program", specToken, []string{""}, "", ErrArgv},
		{"relative program", specToken, []string{"./noisesh"}, "", ErrArgv},
		{"dash program", specToken, []string{"-noisesh"}, "", ErrArgv},
		{"control character", specToken, []string{"noisesh", "a\nb"}, "", ErrArgv},
		{"relative cwd", specToken, []string{"noisesh"}, "home", ErrCwd},
		{"short token", "short", []string{"noisesh"}, "", ErrToken},
		{"token alphabet", strings.Repeat("a", 30) + "!", []string{"noisesh"}, "", ErrToken},
		{"too long", specToken, []string{"noisesh", strings.Repeat("x", MaxSequence)}, "", ErrTooLong},
	}
	for _, c := range cases {
		if _, err := Report(c.token, specPID, specTime, c.argv, c.cwd); !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}
}

func TestTakeTokenUnsets(t *testing.T) {
	t.Setenv(EnvToken, specToken)
	tok, ok := TakeToken()
	if !ok || tok != specToken {
		t.Fatalf("TakeToken = %q, %v", tok, ok)
	}
	if _, still := lookupEnv(EnvToken); still {
		t.Fatalf("%s still set after TakeToken", EnvToken)
	}
	if _, ok := TakeToken(); ok {
		t.Fatal("second TakeToken found a token")
	}
}

func TestReportRejectsInvalidUTF8(t *testing.T) {
	if _, err := Report(specToken, specPID, specTime, []string{"noisesh", "\xff"}, ""); !errors.Is(err, ErrArgv) {
		t.Fatalf("err %v, want ErrArgv", err)
	}
}
