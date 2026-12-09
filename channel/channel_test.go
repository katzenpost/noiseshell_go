package channel

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
)

func TestRequestBodiesRoundTrip(t *testing.T) {
	bodies := []Body{
		&PTY{Term: "xterm-256color", Cols: 80, Rows: 24, XPixels: 640, YPixels: 480},
		&Env{Name: "GIT_PROTOCOL", Value: "version=2"},
		&Shell{},
		&Exec{Command: "rsync --server --sender . /src"},
		&Subsystem{Name: "file"},
		&Winch{Cols: 132, Rows: 43},
		&Signal{Name: "INT"},
		&ExitStatus{Status: 3},
		&ExitSignal{Signal: "SEGV", CoreDumped: true, Message: "boom"},
	}
	seen := map[string]bool{}
	for _, b := range bodies {
		p, err := EncodeRequest(b)
		if err != nil {
			t.Fatalf("%T: %v", b, err)
		}
		got, err := DecodeRequest(b.RequestKind(), p)
		if err != nil {
			t.Fatalf("%T: decode: %v", b, err)
		}
		if !reflect.DeepEqual(got, b) {
			t.Fatalf("%T: got %#v", b, got)
		}
		seen[b.RequestKind()] = true
	}
	for _, k := range Requests {
		if !seen[k] {
			t.Errorf("request kind %q has no body type under test", k)
		}
	}
	if len(seen) != len(Requests) {
		t.Fatalf("%d kinds tested, %d defined", len(seen), len(Requests))
	}
}

func TestRequestVectorsAndErrors(t *testing.T) {
	// exec{0: "ls"} as a CBOR map with integer keys.
	p, _ := EncodeRequest(&Exec{Command: "ls"})
	if hex.EncodeToString(p) != "a100626c73" {
		t.Fatalf("exec vector %x", p)
	}
	// exit_status{0: 0}.
	p, _ = EncodeRequest(&ExitStatus{})
	if hex.EncodeToString(p) != "a10000" {
		t.Fatalf("exit_status vector %x", p)
	}
	if _, err := DecodeRequest("x11", p); !errors.Is(err, ErrUnknownRequest) {
		t.Fatalf("unknown kind: %v", err)
	}
	// Unknown field rejected, wrong type rejected.
	if _, err := DecodeRequest(RequestExec, frame.Params{0xa1, 0x05, 0x00}); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := DecodeRequest(RequestExec, frame.Params{0xa1, 0x00, 0x00}); err == nil {
		t.Fatal("int for string accepted")
	}
	// Empty params decode as the zero body (shell has none).
	b, err := DecodeRequest(RequestShell, nil)
	if err != nil || !reflect.DeepEqual(b, &Shell{}) {
		t.Fatalf("empty params: %v %#v", err, b)
	}
}

// fakeIncoming records the decision.
type fakeIncoming struct {
	typ      string
	accepted bool
	code     uint32
	msg      string
}

func (f *fakeIncoming) Type() string                    { return f.typ }
func (f *fakeIncoming) Params() frame.Params            { return nil }
func (f *fakeIncoming) Accept() (mux.Channel, error)    { f.accepted = true; return nil, nil }
func (f *fakeIncoming) Reject(c uint32, m string) error { f.code, f.msg = c, m; return nil }

func TestRegistry(t *testing.T) {
	r := DefaultRegistry()
	for _, typ := range []string{TypeSession, TypeFile} {
		if _, ok := r[typ]; !ok {
			t.Errorf("%s not registered", typ)
		}
		in := &fakeIncoming{typ: typ}
		if err := r.Serve(in); !errors.Is(err, ErrNotImplemented) {
			t.Errorf("%s: want ErrNotImplemented, got %v", typ, err)
		}
		if in.accepted || in.code != mux.OpenErrRefused {
			t.Errorf("%s: stub must reject with OpenErrRefused, got %+v", typ, in)
		}
	}
	in := &fakeIncoming{typ: "agent"}
	if err := r.Serve(in); !errors.Is(err, ErrUnknownType) {
		t.Fatalf("unknown type: %v", err)
	}
	if in.code != mux.OpenErrUnknownType {
		t.Fatalf("unknown type must be rejected with OpenErrUnknownType, got %d", in.code)
	}
	// A custom opener is called with the incoming.
	called := false
	r["custom"] = OpenerFunc(func(in mux.Incoming) error { called = true; _, err := in.Accept(); return err })
	if err := r.Serve(&fakeIncoming{typ: "custom"}); err != nil || !called {
		t.Fatal("custom opener not called")
	}
}

// The in-band coalescer sends this type's frames first; the two packages
// cannot share the constant because channel imports mux.
func TestSessionIsThePriorityType(t *testing.T) {
	if TypeSession != mux.PriorityType {
		t.Fatalf("channel.TypeSession %q, mux.PriorityType %q", TypeSession, mux.PriorityType)
	}
}
