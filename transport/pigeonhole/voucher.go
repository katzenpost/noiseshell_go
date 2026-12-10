//go:build pigeonhole

package pigeonhole

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/katzenpost/hpqc/bacap"
)

// The Contact Voucher handshake (hpqc/voucher, the protocol kpclientd's
// voucher requests serve), with noiseshd as the joiner and noisesh as the
// inductor. The handshake follows katzenpost pigeonservice/voucher_router
// handshake.go (Mint, Pending.Await, Induct) at 83e9abf, ported because
// that package lives in the katzenpost monorepo this module does not
// import, with two changes taken from hpqc/voucher's documentation and
// pigeonhole_protocols' katzenqt1 client/exec.rs (the code hushphone
// runs): a compact-form reply is framed over boxes 1 on, and the inductor
// reads box 1 back, because a write to a box another inductor took first
// is a silent no-op.
//
//	noiseshd: S := NewStream; m := VoucherMint(S.write, "noiseshd")
//	          write m.Payload to box 0 of the voucher stream; keep m
//	operator: hands m.Voucher (its code) to the user out of band
//	noisesh:  (vw, vr) := VoucherDeriveStream(voucher); read box 0
//	          C := NewStream; i := VoucherInduct(voucher, box 0, who(C.read))
//	          write i.SealedReply from box 1 on; read box 1 back; tombstone box 0
//	          the link: write C, read i.MutatedReadCap (S moved by the salt)
//	noiseshd: read the reply from box 1 on; o := VoucherOpen(m.SecretKey, reply, S.write)
//	          tombstone box 0; the link: write o.MutatedWriteCap, read C

// Voucher errors.
var (
	// ErrVoucherCode: text that is not a voucher code.
	ErrVoucherCode = errors.New("pigeonhole: not a voucher code (44 characters of base64; spaces do not matter)")
	// ErrVoucherSpent: the voucher was used (box 0 tombstoned, or another
	// inductor's reply in box 1), or revoked.
	ErrVoucherSpent = errors.New("pigeonhole: voucher already used or revoked; ask the operator for a new one")
	// ErrVoucherReply: a reply in the voucher stream that is not one.
	ErrVoucherReply = errors.New("pigeonhole: malformed voucher reply")
	// ErrWhoReply: a WhoReply that does not name exactly one stream.
	ErrWhoReply = errors.New("pigeonhole: WhoReply must name exactly one stream")
)

// VoucherCode is the text form of a voucher: standard base64 with
// padding, as pigeonhole_protocols katzenqt1 engine/core.rs voucher_code
// writes it and hushphone shows and scans it.
func VoucherCode(v []byte) string { return base64.StdEncoding.EncodeToString(v) }

// FormatVoucherCode is the code in groups of VoucherCodeGroup characters,
// for reading out (hushphone src/bridge.rs group_code).
func FormatVoucherCode(v []byte) string {
	code := VoucherCode(v)
	var groups []string
	for len(code) > VoucherCodeGroup {
		groups = append(groups, code[:VoucherCodeGroup])
		code = code[VoucherCodeGroup:]
	}
	return strings.Join(append(groups, code), " ")
}

// ParseVoucherCode reads a voucher code, ignoring whitespace such as the
// display grouping (katzenqt1 engine/core.rs parse_voucher_code).
func ParseVoucherCode(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	v, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(v) != VoucherSize {
		return nil, ErrVoucherCode
	}
	return v, nil
}

// VoucherCheck is the check both people compare to know a code arrived
// whole: SHAKE256 of the voucher, its first four bytes big-endian, mod
// 10000, as four digits (hushphone src/sound.rs check).
func VoucherCheck(v []byte) string {
	d := sha3.SumSHAKE256(v, voucherCheckBytes)
	return fmt.Sprintf("%0*d", VoucherCheckDigits, binary.BigEndian.Uint32(d)%voucherCheckModulus)
}

// payloadForm is hpqc/voucher PayloadVersion: the CBOR major type of box
// 0's first byte, a map for the long form, an array for the compact one.
func payloadForm(payload []byte) (int, error) {
	if len(payload) == 0 {
		return 0, ErrVoucherReply
	}
	switch payload[0] >> cborMajorShift {
	case cborMajorMap:
		return payloadFormLong, nil
	case cborMajorArray:
		return payloadFormCompact, nil
	}
	return 0, ErrVoucherReply
}

// frameReply lays a sealed reply out over boxes: the long form in one box
// unframed, the compact form in pieces behind 'C', the last behind 'F'.
func frameReply(form int, sealed []byte, boxSize int) ([][]byte, error) {
	if form == payloadFormLong {
		if len(sealed) > boxSize {
			return nil, fmt.Errorf("%w: long-form reply of %d bytes exceeds a box", ErrVoucherReply, len(sealed))
		}
		return [][]byte{sealed}, nil
	}
	piece := boxSize - replyTagSize
	var out [][]byte
	for {
		if len(sealed) <= piece {
			return append(out, append([]byte{replyFinal}, sealed...)), nil
		}
		out = append(out, append([]byte{replyContinued}, sealed[:piece]...))
		sealed = sealed[piece:]
	}
}

// whoReply is the WhoReply the inductor seals: the shape of the group chat
// ReplyWho with one member, as voucher_router handshake.go writes it.
type whoReply struct {
	PleaseAdds []pleaseAdd `cbor:"please_adds"`
}

type pleaseAdd struct {
	DisplayName string `cbor:"display_name"`
	ReadCap     []byte `cbor:"read_cap"`
}

func encodeWhoReply(displayName string, rc *bacap.ReadCap) ([]byte, error) {
	b, err := rc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return marshal(&whoReply{PleaseAdds: []pleaseAdd{{DisplayName: displayName, ReadCap: b}}})
}

func decodeWhoReply(b []byte) (*bacap.ReadCap, error) {
	var w whoReply
	if err := unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWhoReply, err)
	}
	if len(w.PleaseAdds) != 1 {
		return nil, ErrWhoReply
	}
	return bacap.ReadCapFromBytes(w.PleaseAdds[0].ReadCap)
}

// pendingState is a minted voucher waiting for its reply, as the server
// persists it. It holds the voucher's secret key and the server's stream.
type pendingState struct {
	Version   uint32 `cbor:"0,keyasint"`
	Voucher   []byte `cbor:"1,keyasint"`
	Form      int    `cbor:"2,keyasint"`
	SecretKey []byte `cbor:"3,keyasint"`
	// WriteCap is the server's stream before the salt moves it.
	WriteCap []byte `cbor:"4,keyasint"`
	// VoucherWriteCap is the voucher stream's: its read cap and box
	// indices follow from it, and box 0 is tombstoned with it.
	VoucherWriteCap []byte `cbor:"5,keyasint"`
	Created         int64  `cbor:"6,keyasint"`
}

// pending is a decoded pendingState.
type pending struct {
	name      string
	voucher   []byte
	form      int
	secretKey []byte
	wc        *bacap.WriteCap
	vwc       *bacap.WriteCap
	created   time.Time
}

func (p *pending) state() (*pendingState, error) {
	wc, err := p.wc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	vwc, err := p.vwc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &pendingState{Version: voucherStateVersion, Voucher: p.voucher, Form: p.form, SecretKey: p.secretKey, WriteCap: wc, VoucherWriteCap: vwc, Created: p.created.Unix()}, nil
}

func pendingFrom(name string, b []byte) (*pending, error) {
	var s pendingState
	if err := unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Version != voucherStateVersion {
		return nil, fmt.Errorf("pigeonhole: voucher state version %d", s.Version)
	}
	wc, err := bacap.NewWriteCapFromBytes(s.WriteCap)
	if err != nil {
		return nil, err
	}
	vwc, err := bacap.NewWriteCapFromBytes(s.VoucherWriteCap)
	if err != nil {
		return nil, err
	}
	return &pending{name: name, voucher: s.Voucher, form: s.Form, secretKey: s.SecretKey, wc: wc, vwc: vwc, created: time.Unix(s.Created, 0)}, nil
}

// box1 is the first reply box of a voucher stream.
func box1(rc *bacap.ReadCap) (*bacap.MessageBoxIndex, error) {
	return rc.GetMessageBoxIndex().NextIndex()
}

// mint creates the server's stream, mints a voucher for it and publishes
// the payload in box 0.
func (t *Transport) mint(ctx context.Context, name string) (*pending, error) {
	wc, _, _, err := t.ph.NewStream()
	if err != nil {
		return nil, err
	}
	m, err := t.ph.VoucherMint(ctx, wc, ServerDisplayName)
	if err != nil {
		return nil, err
	}
	form, err := payloadForm(m.Payload)
	if err != nil {
		return nil, err
	}
	if _, err := writeRetry(ctx, t.ph, m.VoucherWriteCap, m.VoucherWriteCap.GetMessageBoxIndex(), m.Payload); err != nil {
		return nil, err
	}
	return &pending{name: name, voucher: m.Voucher, form: form, secretKey: m.SecretKey, wc: wc, vwc: m.VoucherWriteCap, created: time.Now()}, nil
}

// induct is the client's side: read box 0, create the client's stream,
// write the sealed reply naming it, and return the link's capabilities.
func (t *Transport) induct(ctx context.Context, voucher []byte) (wc *bacap.WriteCap, first *bacap.MessageBoxIndex, peer *bacap.ReadCap, err error) {
	vwc, vrc, err := t.ph.VoucherDeriveStream(ctx, voucher)
	if err != nil {
		return nil, nil, nil, err
	}
	box0 := vrc.GetMessageBoxIndex()
	payload, idx, err := readWait(ctx, t.ph, vrc, box0, t.poll)
	if errors.Is(err, ErrTombstone) {
		return nil, nil, nil, ErrVoucherSpent
	}
	if err != nil {
		return nil, nil, nil, err
	}
	form, err := payloadForm(payload)
	if err != nil {
		return nil, nil, nil, err
	}
	wc, rc, first, err := t.ph.NewStream()
	if err != nil {
		return nil, nil, nil, err
	}
	who, err := encodeWhoReply(ClientDisplayName, rc)
	if err != nil {
		return nil, nil, nil, err
	}
	ind, err := t.ph.VoucherInduct(ctx, voucher, payload, who)
	if err != nil {
		return nil, nil, nil, err
	}
	pieces, err := frameReply(form, ind.SealedReply, t.ph.MaxPlaintext())
	if err != nil {
		return nil, nil, nil, err
	}
	for i, p := range pieces {
		if i == 0 {
			// Box 1 decides which inductor the voucher belongs to.
			if idx, err = t.claim(ctx, vwc, vrc, idx, p); err != nil {
				return nil, nil, nil, err
			}
			continue
		}
		if idx, err = writeRetry(ctx, t.ph, vwc, idx, p); err != nil {
			return nil, nil, nil, err
		}
	}
	// Box 0 is spent: tombstone it so the voucher cannot be inducted
	// again (voucher_router handshake.go does the same); the server
	// tombstones it too once it has the reply.
	if err := t.ph.Tombstone(ctx, vwc, box0); err != nil && ctx.Err() != nil {
		return nil, nil, nil, ctx.Err()
	}
	return wc, first, ind.MutatedReadCap, nil
}

// claim writes the first reply piece to box 1 and reads it back: a write
// to a box another inductor took first leaves theirs in place, so only the
// read tells this inductor whether it holds the voucher.
func (t *Transport) claim(ctx context.Context, vwc *bacap.WriteCap, vrc *bacap.ReadCap, idx *bacap.MessageBoxIndex, piece []byte) (*bacap.MessageBoxIndex, error) {
	for {
		// A failed write is retried below, after the read shows the box
		// still empty.
		_, _ = t.ph.Write(ctx, vwc, idx, piece)
		got, next, err := t.ph.Read(ctx, vrc, idx)
		switch {
		case err == nil && bytes.Equal(got, piece):
			return next, nil
		case err == nil, errors.Is(err, ErrTombstone):
			return nil, ErrVoucherSpent
		case ctx.Err() != nil:
			return nil, ctx.Err()
		}
		if err := sleepJitter(ctx, RetryInterval); err != nil {
			return nil, err
		}
	}
}

// awaitReply is the server's side: wait for the reply from box 1 on, open
// it, and return the link's capabilities. A reply that is not one (written
// by someone else holding the voucher) is ErrVoucherReply.
func (t *Transport) awaitReply(ctx context.Context, p *pending) (wc *bacap.WriteCap, peer *bacap.ReadCap, err error) {
	vrc := p.vwc.ReadCap()
	idx, err := box1(vrc)
	if err != nil {
		return nil, nil, err
	}
	var sealed []byte
	for {
		piece, next, err := readWait(ctx, t.ph, vrc, idx, t.poll)
		if errors.Is(err, ErrTombstone) {
			return nil, nil, ErrVoucherReply
		}
		if err != nil {
			return nil, nil, err
		}
		if p.form == payloadFormLong {
			sealed = piece
			break
		}
		if len(piece) < replyTagSize || (piece[0] != replyContinued && piece[0] != replyFinal) {
			return nil, nil, ErrVoucherReply
		}
		sealed = append(sealed, piece[replyTagSize:]...)
		if piece[0] == replyFinal {
			break
		}
		idx = next
	}
	o, err := t.ph.VoucherOpen(ctx, p.secretKey, sealed, p.wc)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrVoucherReply, err)
	}
	peer, err = decodeWhoReply(o.WhoReply)
	if err != nil {
		return nil, nil, err
	}
	return o.MutatedWriteCap, peer, nil
}
