package filemode

import (
	"bytes"
	"testing"
)

// Requests come from the client and replies from the server, each the
// other's adversary: reading either must never panic.
func FuzzReadFrame(f *testing.F) {
	var buf bytes.Buffer
	WriteFrame(&buf, &Request{ID: 1, Op: OpWalk})
	f.Add(buf.Bytes())
	buf.Reset()
	hello, _ := Marshal(&Hello{Version: Version, MaxRead: 1, MaxWrite: 1})
	WriteFrame(&buf, &Reply{Result: hello})
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		var req Request
		if ReadFrame(bytes.NewReader(b), &req) == nil {
			for _, v := range []any{&WalkParams{}, &OpenatParams{}, &ReadParams{}} {
				Unmarshal(req.Params, v)
			}
		}
		var rep Reply
		if ReadFrame(bytes.NewReader(b), &rep) == nil {
			for _, v := range []any{&Hello{}, &EntriesResult{}, &DataResult{}, &AttrsResult{}} {
				Unmarshal(rep.Result, v)
			}
		}
	})
}
