package inbandmux

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/transport"
)

// The interop vectors (testdata/interop, see its README) replayed at the
// wire: a raw peer holding the other end of the Noise session sends the
// "in" frames as records and decrypts what the mux sends, which must be
// the "out" frames in order.

type vecFrame struct {
	Kind   string `json:"kind"`
	Ch     uint32 `json:"ch"`
	PeerCh uint32 `json:"peer_ch"`
	Type   string `json:"type"`
	Window uint32 `json:"window"`
	Params string `json:"params"`
	Code   uint32 `json:"code"`
	Msg    string `json:"msg"`
	Data   string `json:"data"`
	N      uint32 `json:"n"`
	ID     uint32 `json:"id"`
	Req    string `json:"req"`
	OK     bool   `json:"ok"`
	Seq    uint64 `json:"input_seq"`
	Off    uint64 `json:"output_offset"`
}

type vecStep struct {
	In     *vecFrame `json:"in"`
	Out    *vecFrame `json:"out"`
	Act    string    `json:"act"`
	Expect string    `json:"expect"`
	Type   string    `json:"type"`
	Code   uint32    `json:"code"`
	Msg    string    `json:"msg"`
	Data   string    `json:"data"`
	Error  string    `json:"error"`
	Req    string    `json:"req"`
	Params string    `json:"params"`
	OK     bool      `json:"ok"`
	Seq    uint64    `json:"input_seq"`
}

type vector struct {
	Name  string    `json:"name"`
	Steps []vecStep `json:"steps"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (v *vecFrame) frame(t *testing.T) frame.Frame {
	p := frame.Params(unhex(t, v.Params))
	d := unhex(t, v.Data)
	switch v.Kind {
	case "open":
		return &frame.Open{Ch: v.Ch, Type: v.Type, Window: v.Window, Params: p}
	case "open_ok":
		return &frame.OpenOK{Ch: v.Ch, PeerCh: v.PeerCh, Window: v.Window}
	case "open_err":
		return &frame.OpenErr{Ch: v.Ch, Code: v.Code, Msg: v.Msg}
	case "data":
		return &frame.Data{Ch: v.Ch, Bytes: d}
	case "stderr":
		return &frame.Stderr{Ch: v.Ch, Bytes: d}
	case "credit":
		return &frame.Credit{Ch: v.Ch, N: v.N}
	case "eof":
		return &frame.EOF{Ch: v.Ch}
	case "eor":
		return &frame.EOR{Ch: v.Ch}
	case "close":
		return &frame.Close{Ch: v.Ch}
	case "request":
		return &frame.Request{Ch: v.Ch, ID: v.ID, Kind_: v.Req, Params: p}
	case "reply":
		return &frame.Reply{Ch: v.Ch, ID: v.ID, OK: v.OK, Params: p}
	case "echo_ack":
		return &frame.EchoAck{Ch: v.Ch, InputSeq: v.Seq, Out: v.Off}
	}
	t.Fatalf("vector frame kind %q", v.Kind)
	return nil
}

// rawPeer is the far end of a mux: it speaks records directly.
type rawPeer struct {
	t      *testing.T
	conn   net.Conn
	sess   *noise.Session
	frames chan frame.Frame
	errc   chan error
}

func (p *rawPeer) send(fs ...frame.Frame) {
	items := make([][]byte, 0, len(fs))
	for _, f := range fs {
		b, err := frame.Marshal(f)
		if err != nil {
			p.t.Fatal(err)
		}
		items = append(items, b)
	}
	ct, err := p.sess.Send.Encrypt(nil, nil, encodeBatch(items))
	if err != nil {
		p.t.Fatal(err)
	}
	if err := noise.WriteRecord(p.conn, ct); err != nil {
		p.t.Fatal(err)
	}
}

func (p *rawPeer) readLoop() {
	for {
		ct, err := noise.ReadRecord(p.conn)
		if err != nil {
			p.errc <- err
			return
		}
		pt, err := p.sess.Recv.Decrypt(nil, nil, ct)
		if err != nil {
			p.errc <- err
			return
		}
		fs, err := decodeBatch(pt)
		if err != nil {
			p.errc <- err
			return
		}
		for _, f := range fs {
			if _, ok := f.(*frame.Rekey); !ok {
				p.frames <- f
			}
		}
	}
}

// next returns the mux's next frame; the connection ending is nil.
func (p *rawPeer) next() frame.Frame {
	select {
	case f := <-p.frames:
		return f
	case <-p.errc:
		return nil
	case <-time.After(5 * time.Second):
		p.t.Fatal("no frame from the mux")
		return nil
	}
}

// quiet checks nothing is pending: a ping's pong is the next frame.
func (p *rawPeer) quiet() {
	p.send(&frame.Ping{})
	if f := p.next(); !reflect.DeepEqual(f, &frame.Pong{}) {
		p.t.Fatalf("want nothing more before pong, got %#v", f)
	}
}

func rawPair(t *testing.T) (*Mux, *rawPeer) {
	a, b := net.Pipe()
	ini, _ := noise.Initiator(xxInst, static(t), nil, nil)
	res, _ := noise.Responder(xxInst, static(t), nil)
	done := make(chan *noise.Session, 1)
	go func() {
		s, _, err := noise.Run(res, b, nil)
		if err != nil {
			t.Error(err)
		}
		done <- s
	}()
	si, _, err := noise.Run(ini, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := New(&pipeConn{Conn: a, caps: transport.Caps{RTTHint: time.Millisecond}}, si)
	p := &rawPeer{t: t, conn: b, sess: <-done, frames: make(chan frame.Frame, 64), errc: make(chan error, 1)}
	go p.readLoop()
	t.Cleanup(func() { m.Close(); b.Close() })
	return m, p
}

func TestInteropVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/interop/channel.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Window  uint32   `json:"window"`
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Window != mux.InitialWindow {
		t.Fatalf("vectors assume window %d, mux uses %d", file.Window, mux.InitialWindow)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) { replay(t, v) })
	}
}

func replay(t *testing.T, v vector) {
	m, p := rawPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		ch      mux.Channel
		opened  = make(chan error, 1)
		in      mux.Incoming
		replied = make(chan bool, 1)
		peerReq *mux.Request
	)
	openCx, openStop := context.WithCancel(ctx)
	defer openStop()
	reqCx, reqStop := context.WithCancel(ctx)
	defer reqStop()
	violated := false
	for i, s := range v.Steps {
		where := fmt.Sprintf("step %d", i)
		switch {
		case s.In != nil:
			p.send(s.In.frame(t))
		case s.Out != nil:
			want := s.Out.frame(t)
			if got := p.next(); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: mux sent %#v, want %#v", where, got, want)
			}
		case s.Act != "":
			switch s.Act {
			case "open":
				go func() {
					c, err := m.Open(openCx, s.Type, nil)
					ch = c
					opened <- err
				}()
			case "cancel_open":
				openStop()
				if err := <-opened; !errors.Is(err, context.Canceled) {
					t.Fatalf("%s: open after cancel: %v", where, err)
				}
			case "accept", "serve_session":
				if in == nil {
					var err error
					if in, err = m.Accept(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if s.Act == "serve_session" {
					go session.Serve(ctx, in, session.ServerOptions{User: "u", Shell: "/bin/sh"})
					break
				}
				c, err := in.Accept()
				if err != nil {
					t.Fatal(err)
				}
				ch = c
			case "reject":
				if err := in.Reject(s.Code, s.Msg); err != nil {
					t.Fatal(err)
				}
			case "write", "write_stderr":
				var w io.Writer = ch
				if s.Act == "write_stderr" {
					w = ch.Stderr()
				}
				_, err := w.Write(unhex(t, s.Data))
				switch s.Error {
				case "":
					if err != nil {
						t.Fatalf("%s: write: %v", where, err)
					}
				case "closed":
					if !errors.Is(err, mux.ErrClosed) {
						t.Fatalf("%s: write: %v, want closed", where, err)
					}
				case "peer_stopped_reading":
					if !errors.Is(err, mux.ErrPeerStoppedReading) {
						t.Fatalf("%s: write: %v, want peer stopped reading", where, err)
					}
				}
			case "echo_ack":
				if err := ch.EchoAck(s.Seq); err != nil {
					t.Fatalf("%s: echo_ack: %v", where, err)
				}
			case "close_write":
				ch.CloseWrite()
			case "close_read":
				ch.CloseRead()
			case "close":
				ch.Close()
			case "request":
				go func() {
					ok, _, err := ch.Request(reqCx, s.Req, unhex(t, s.Params))
					if err == nil {
						replied <- ok
					}
				}()
			case "cancel_request":
				reqStop()
				// Let Request see the cancellation before the late reply.
				time.Sleep(20 * time.Millisecond)
			case "reply":
				if err := peerReq.Reply(s.OK, nil); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatalf("%s: unknown act %q", where, s.Act)
			}
		case s.Expect != "":
			switch s.Expect {
			case "open_ok":
				if err := <-opened; err != nil {
					t.Fatalf("%s: open: %v", where, err)
				}
			case "open_err":
				var oe *mux.OpenError
				if err := <-opened; !errors.As(err, &oe) || oe.Code != s.Code {
					t.Fatalf("%s: open: %v, want open_err %d", where, err, s.Code)
				}
			case "incoming":
				var err error
				if in, err = m.Accept(ctx); err != nil || in.Type() != s.Type {
					t.Fatalf("%s: accept: %v", where, err)
				}
			case "read":
				want := unhex(t, s.Data)
				got := make([]byte, len(want))
				if _, err := io.ReadFull(ch, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s: read %q %v", where, got, err)
				}
			case "read_echo":
				// The data, then the marker at exactly that position.
				want := unhex(t, s.Data)
				var got []byte
				buf := make([]byte, len(want)+1)
				for {
					n, ack, err := ch.ReadEchoAck(buf)
					if err != nil {
						t.Fatalf("%s: read_echo: %v", where, err)
					}
					got = append(got, buf[:n]...)
					if ack != 0 {
						if ack != s.Seq || !bytes.Equal(got, want) {
							t.Fatalf("%s: echo_ack %d after %x, want %d after %x", where, ack, got, s.Seq, want)
						}
						break
					}
				}
			case "read_eof":
				if b, err := io.ReadAll(ch); err != nil || len(b) != 0 {
					t.Fatalf("%s: want eof, got %q %v", where, b, err)
				}
			case "reply":
				if ok := <-replied; ok != s.OK {
					t.Fatalf("%s: reply %v", where, ok)
				}
			case "request":
				select {
				case peerReq = <-ch.Requests():
				case <-time.After(5 * time.Second):
				}
				if peerReq == nil || peerReq.Kind != s.Req {
					t.Fatalf("%s: request %+v", where, peerReq)
				}
			case "quiet":
				p.quiet()
			case "violation":
				if f := p.next(); f != nil {
					t.Fatalf("%s: want the connection closed, got %#v", where, f)
				}
				violated = true
			default:
				t.Fatalf("%s: unknown expectation %q", where, s.Expect)
			}
		}
	}
	if !violated {
		p.quiet()
	}
}
