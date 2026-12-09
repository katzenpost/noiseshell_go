package muxtest

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/session"
)

// Trace records the frames a mux receives, per channel, in arrival order,
// for wire-order tests. Its Record method is the mux's trace tap.
type Trace struct {
	mu  sync.Mutex
	seq map[uint32][]string
}

// Record notes frame f on channel ch; nil means the channel's transport
// stream ended (FIN or reset).
func (tr *Trace) Record(ch uint32, f frame.Frame) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.seq == nil {
		tr.seq = map[uint32][]string{}
	}
	var s string
	switch f := f.(type) {
	case nil:
		s = "fin"
	case *frame.Data:
		s = "data"
	case *frame.Stderr:
		s = "stderr"
	case *frame.EOF:
		s = "eof"
	case *frame.Close:
		s = "close"
	case *frame.Request:
		s = "request:" + f.Kind_
	default:
		return // open_ok, replies, credit: not part of the exit order
	}
	tr.seq[ch] = append(tr.seq[ch], s)
}

// take returns and forgets the sequences recorded so far.
func (tr *Trace) take() map[uint32][]string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	s := tr.seq
	tr.seq = nil
	return s
}

// SessionExitOrder runs commands through session.Run on client against
// session.Serve on server and checks, from the client's received frames,
// that each command's exit_status or exit_signal arrives after its last
// stdout and stderr data and after eof, that close follows it and comes
// last, and that the stream does not end before close (native FIN).
func SessionExitOrder(t *testing.T, client, server mux.Mux, tr *Trace) {
	// Thirty sessions under -race outlast one Timeout: the server loop
	// lives for the test, each Run gets its own deadline.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			in, err := server.Accept(ctx)
			if err != nil {
				return
			}
			go session.Serve(ctx, in, session.ServerOptions{User: "u", Shell: "/bin/sh"})
		}
	}()
	tr.take()
	for _, tc := range []struct {
		cmd       string
		code      int
		out, errs string
		exit      string
	}{
		{"printf out; printf err >&2; exit 3", 3, "out", "err", "request:exit_status"},
		{"printf out; printf err >&2; kill -TERM $$", session.ExitSignalBase + int(syscall.SIGTERM), "out", "err", "request:exit_signal"},
		{"i=0; while [ $i -lt 200 ]; do printf %0512d 0; printf e >&2; i=$((i+1)); done", 0, strings.Repeat("0", 512*200), strings.Repeat("e", 200), "request:exit_status"},
	} {
		for range 10 {
			var out, errs bytes.Buffer
			rctx, rcancel := context.WithTimeout(ctx, Timeout)
			code, err := session.Run(rctx, client, session.Request{Command: tc.cmd}, session.Stdio{Stdout: &out, Stderr: &errs}, nil)
			rcancel()
			if err != nil || code != tc.code || out.String() != tc.out || errs.String() != tc.errs {
				t.Fatalf("%q: code %d err %v, %d bytes out, %d err", tc.cmd, code, err, out.Len(), errs.Len())
			}
			seqs := tr.take()
			if len(seqs) != 1 {
				t.Fatalf("%q: frames on %d channels, want 1: %v", tc.cmd, len(seqs), seqs)
			}
			for _, seq := range seqs {
				if err := checkExitOrder(seq, tc.exit); err != nil {
					t.Fatalf("%q: %v: %v", tc.cmd, err, seq)
				}
			}
		}
	}
}

func checkExitOrder(seq []string, exit string) error {
	idx := func(s string) int {
		for i, x := range seq {
			if x == s {
				return i
			}
		}
		return -1
	}
	n := len(seq)
	eof, rep, cl := idx("eof"), idx(exit), idx("close")
	switch {
	case eof < 0 || rep < 0 || cl < 0:
		return fmt.Errorf("missing eof, %s or close", exit)
	case cl != n-1:
		return fmt.Errorf("close is not last")
	case rep != cl-1 || eof != rep-1:
		return fmt.Errorf("want eof, %s, close at the end", exit)
	}
	for _, x := range seq[:eof] {
		if x != "data" && x != "stderr" {
			return fmt.Errorf("%s before eof", x)
		}
	}
	return nil
}
