package frame

import "github.com/fxamacker/cbor/v2"

// Kind identifies a frame type. Values are part of the wire format.
type Kind uint8

// Frame kinds, modelled on RFC 4254 and simplified (PLAN section 3.3).
const (
	KindOpen        Kind = 1
	KindOpenOK      Kind = 2
	KindOpenErr     Kind = 3
	KindData        Kind = 4
	KindStderr      Kind = 5
	KindCredit      Kind = 6
	KindEOF         Kind = 7
	KindEOR         Kind = 8
	KindClose       Kind = 9
	KindRequest     Kind = 10
	KindReply       Kind = 11
	KindGlobal      Kind = 12
	KindGlobalReply Kind = 13
	KindRekey       Kind = 14
	KindPing        Kind = 15
	KindPong        Kind = 16
	KindEchoAck     Kind = 17
	KindRefused     Kind = 18
)

// Frame is implemented by every frame struct.
type Frame interface {
	Kind() Kind
}

// Params is an opaque CBOR map whose keys depend on the channel or request
// kind; the channel layer decodes it with the same strict DecMode.
type Params = cbor.RawMessage

// Open asks the peer to open channel Ch of the given type.
type Open struct {
	Ch     uint32 `cbor:"0,keyasint"`
	Type   string `cbor:"1,keyasint"`
	Window uint32 `cbor:"2,keyasint"`
	Params Params `cbor:"3,keyasint,omitempty"`
}

// OpenOK confirms an Open; PeerCh is the opener's channel id.
type OpenOK struct {
	Ch     uint32 `cbor:"0,keyasint"`
	PeerCh uint32 `cbor:"1,keyasint"`
	Window uint32 `cbor:"2,keyasint"`
}

// OpenErr refuses an Open.
type OpenErr struct {
	Ch   uint32 `cbor:"0,keyasint"`
	Code uint32 `cbor:"1,keyasint"`
	Msg  string `cbor:"2,keyasint"`
}

// Data carries channel bytes (inbandmux only).
type Data struct {
	Ch    uint32 `cbor:"0,keyasint"`
	Bytes []byte `cbor:"1,keyasint"`
}

// Stderr carries extended (stderr) bytes (inbandmux only).
type Stderr struct {
	Ch    uint32 `cbor:"0,keyasint"`
	Bytes []byte `cbor:"1,keyasint"`
}

// Credit grants N more bytes of window (inbandmux only).
type Credit struct {
	Ch uint32 `cbor:"0,keyasint"`
	N  uint32 `cbor:"1,keyasint"`
}

// EOF: the sender will send no more data on Ch.
type EOF struct {
	Ch uint32 `cbor:"0,keyasint"`
}

// EOR: the sender will read no more data on Ch (OpenSSH's eow).
type EOR struct {
	Ch uint32 `cbor:"0,keyasint"`
}

// Close ends channel Ch in both directions.
type Close struct {
	Ch uint32 `cbor:"0,keyasint"`
}

// Request is a channel request (pty, env, shell, exec, ...).
type Request struct {
	Ch     uint32 `cbor:"0,keyasint"`
	ID     uint32 `cbor:"1,keyasint"`
	Kind_  string `cbor:"2,keyasint"`
	Params Params `cbor:"3,keyasint,omitempty"`
}

// Reply answers a Request.
type Reply struct {
	Ch     uint32 `cbor:"0,keyasint"`
	ID     uint32 `cbor:"1,keyasint"`
	OK     bool   `cbor:"2,keyasint"`
	Params Params `cbor:"3,keyasint,omitempty"`
}

// Global is a connection-wide request.
type Global struct {
	ID     uint32 `cbor:"0,keyasint"`
	Kind_  string `cbor:"1,keyasint"`
	Params Params `cbor:"2,keyasint,omitempty"`
}

// GlobalReply answers a Global.
type GlobalReply struct {
	ID     uint32 `cbor:"0,keyasint"`
	OK     bool   `cbor:"1,keyasint"`
	Params Params `cbor:"2,keyasint,omitempty"`
}

// Rekey tells the peer both cipher states rekey now.
type Rekey struct{}

// Ping requests a Pong.
type Ping struct{}

// Pong answers a Ping.
type Pong struct{}

// EchoAck tells the client that input up to InputSeq reached the PTY and
// that the first Out bytes of the channel's data (the sender's count of
// data bytes it had queued on the channel when it queued this frame)
// show its effect. The receiver places the marker at Out; on an ordered
// stream that is exactly the data received before it (phase 5b, spec
// 5.1).
type EchoAck struct {
	Ch       uint32 `cbor:"0,keyasint"`
	InputSeq uint64 `cbor:"1,keyasint"`
	Out      uint64 `cbor:"2,keyasint"`
}

// Refused is the server's only post-handshake message to a client it does
// not authorize: the connection ends after it. It carries no reason on
// purpose, so a probe learns neither whether the account exists nor which
// key would have been accepted.
type Refused struct{}

// Kind implements Frame.
func (Open) Kind() Kind { return KindOpen }

// Kind implements Frame.
func (OpenOK) Kind() Kind { return KindOpenOK }

// Kind implements Frame.
func (OpenErr) Kind() Kind { return KindOpenErr }

// Kind implements Frame.
func (Data) Kind() Kind { return KindData }

// Kind implements Frame.
func (Stderr) Kind() Kind { return KindStderr }

// Kind implements Frame.
func (Credit) Kind() Kind { return KindCredit }

// Kind implements Frame.
func (EOF) Kind() Kind { return KindEOF }

// Kind implements Frame.
func (EOR) Kind() Kind { return KindEOR }

// Kind implements Frame.
func (Close) Kind() Kind { return KindClose }

// Kind implements Frame.
func (Request) Kind() Kind { return KindRequest }

// Kind implements Frame.
func (Reply) Kind() Kind { return KindReply }

// Kind implements Frame.
func (Global) Kind() Kind { return KindGlobal }

// Kind implements Frame.
func (GlobalReply) Kind() Kind { return KindGlobalReply }

// Kind implements Frame.
func (Rekey) Kind() Kind { return KindRekey }

// Kind implements Frame.
func (Ping) Kind() Kind { return KindPing }

// Kind implements Frame.
func (Pong) Kind() Kind { return KindPong }

// Kind implements Frame.
func (EchoAck) Kind() Kind { return KindEchoAck }

// Kind implements Frame.
func (Refused) Kind() Kind { return KindRefused }

// newFrame returns an empty frame of the given kind, or nil if unknown.
func newFrame(k Kind) Frame {
	switch k {
	case KindOpen:
		return &Open{}
	case KindOpenOK:
		return &OpenOK{}
	case KindOpenErr:
		return &OpenErr{}
	case KindData:
		return &Data{}
	case KindStderr:
		return &Stderr{}
	case KindCredit:
		return &Credit{}
	case KindEOF:
		return &EOF{}
	case KindEOR:
		return &EOR{}
	case KindClose:
		return &Close{}
	case KindRequest:
		return &Request{}
	case KindReply:
		return &Reply{}
	case KindGlobal:
		return &Global{}
	case KindGlobalReply:
		return &GlobalReply{}
	case KindRekey:
		return &Rekey{}
	case KindPing:
		return &Ping{}
	case KindPong:
		return &Pong{}
	case KindEchoAck:
		return &EchoAck{}
	case KindRefused:
		return &Refused{}
	}
	return nil
}
