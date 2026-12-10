//go:build pigeonhole

package thinclient

import (
	"context"
	"fmt"
)

// The Contact Voucher messages mirror client/thin/thin_messages.go (the
// requests) and client/thin/thin_events.go (the replies) at katzenpost
// v0.0.113, unchanged at upstream main 83e9abf, and the calls mirror
// client/thin/voucher.go. The daemon serves all four from hpqc/voucher
// with no mixnet traffic (client/voucher.go upstream): capabilities and
// keys cross the wire as opaque bytes, and the daemon supplies every seed.
// The Rust thin client (katzenpost/thin_client) sends the same four, which
// is all a Contact Voucher handshake needs besides box reads and writes.

// The VoucherPayload forms a VoucherMint can ask for.
const (
	// VoucherFormDefault leaves the form to the daemon (compact); it is
	// left off the wire.
	VoucherFormDefault uint8 = 0
	// VoucherFormLong is the signed CBOR map form; its reply is the MKEM
	// ciphertext in VoucherStream box 1.
	VoucherFormLong uint8 = 1
	// VoucherFormCompact is the signed CBOR array form; its reply is a
	// sealed box framed over VoucherStream boxes 1 on.
	VoucherFormCompact uint8 = 2
)

// VoucherMint mints a Voucher from the joiner's MessageStream write cap.
type VoucherMint struct {
	QueryID         *QueryID `cbor:"query_id"`
	MessageWriteCap []byte   `cbor:"message_write_cap"`
	DisplayName     string   `cbor:"display_name"`
	Form            uint8    `cbor:"form,omitempty"`
}

// VoucherInduct verifies a published VoucherPayload and seals WhoReply to
// the joiner.
type VoucherInduct struct {
	QueryID        *QueryID `cbor:"query_id"`
	Voucher        []byte   `cbor:"voucher"`
	VoucherPayload []byte   `cbor:"voucher_payload"`
	WhoReply       []byte   `cbor:"who_reply"`
}

// VoucherOpen opens the inductor's sealed reply with the joiner's secret
// key and mutates the joiner's write cap by the salt inside.
type VoucherOpen struct {
	QueryID          *QueryID `cbor:"query_id"`
	VoucherSecretKey []byte   `cbor:"voucher_secret_key"`
	SealedReply      []byte   `cbor:"sealed_reply"`
	MessageWriteCap  []byte   `cbor:"message_write_cap"`
}

// VoucherDeriveStream derives the VoucherStream capabilities from a
// Voucher.
type VoucherDeriveStream struct {
	QueryID *QueryID `cbor:"query_id"`
	Voucher []byte   `cbor:"voucher"`
}

// VoucherMintReply answers VoucherMint: the Voucher to hand over out of
// band, the payload for VoucherStream box 0, that stream's capabilities and
// the reply keypair (keep VoucherSecretKey to open the reply).
type VoucherMintReply struct {
	QueryID          *QueryID `cbor:"query_id"`
	Voucher          []byte   `cbor:"voucher"`
	VoucherPayload   []byte   `cbor:"voucher_payload"`
	VoucherWriteCap  []byte   `cbor:"voucher_write_cap"`
	VoucherReadCap   []byte   `cbor:"voucher_read_cap"`
	VoucherSecretKey []byte   `cbor:"voucher_secret_key"`
	VoucherPublicKey []byte   `cbor:"voucher_public_key"`
	ErrorCode        uint8    `cbor:"error_code"`
}

// VoucherInductReply answers VoucherInduct: the joiner's salt-mutated read
// cap and the sealed reply to write from VoucherStream box 1.
type VoucherInductReply struct {
	QueryID               *QueryID `cbor:"query_id"`
	DisplayName           string   `cbor:"display_name"`
	MutatedMessageReadCap []byte   `cbor:"mutated_message_read_cap"`
	SealedReply           []byte   `cbor:"sealed_reply"`
	VoucherWriteCap       []byte   `cbor:"voucher_write_cap"`
	VoucherReadCap        []byte   `cbor:"voucher_read_cap"`
	Salt                  []byte   `cbor:"salt"`
	ErrorCode             uint8    `cbor:"error_code"`
}

// VoucherOpenReply answers VoucherOpen: the opened WhoReply and the
// joiner's salt-mutated write cap.
type VoucherOpenReply struct {
	QueryID                *QueryID `cbor:"query_id"`
	WhoReply               []byte   `cbor:"who_reply"`
	Salt                   []byte   `cbor:"salt"`
	MutatedMessageWriteCap []byte   `cbor:"mutated_message_write_cap"`
	ErrorCode              uint8    `cbor:"error_code"`
}

// VoucherDeriveStreamReply answers VoucherDeriveStream.
type VoucherDeriveStreamReply struct {
	QueryID         *QueryID `cbor:"query_id"`
	VoucherWriteCap []byte   `cbor:"voucher_write_cap"`
	VoucherReadCap  []byte   `cbor:"voucher_read_cap"`
	ErrorCode       uint8    `cbor:"error_code"`
}

// VoucherMint mints a Voucher for the stream messageWriteCap (a marshalled
// bacap.WriteCap) writes, in form (VoucherFormDefault for the daemon's
// choice). No mixnet traffic.
func (c *Client) VoucherMint(ctx context.Context, messageWriteCap []byte, displayName string, form uint8) (*VoucherMintReply, error) {
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{VoucherMint: &VoucherMint{QueryID: id, MessageWriteCap: messageWriteCap, DisplayName: displayName, Form: form}})
	if err != nil {
		return nil, err
	}
	v := r.VoucherMintReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	if len(v.Voucher) == 0 || len(v.VoucherWriteCap) == 0 || len(v.VoucherSecretKey) == 0 {
		return nil, fmt.Errorf("%w: VoucherMintReply without a voucher", ErrWrongReply)
	}
	return v, nil
}

// VoucherInduct verifies payload (read from VoucherStream box 0) against
// voucher and seals whoReply to the joiner. No mixnet traffic.
func (c *Client) VoucherInduct(ctx context.Context, voucher, payload, whoReply []byte) (*VoucherInductReply, error) {
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{VoucherInduct: &VoucherInduct{QueryID: id, Voucher: voucher, VoucherPayload: payload, WhoReply: whoReply}})
	if err != nil {
		return nil, err
	}
	v := r.VoucherInductReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	if len(v.MutatedMessageReadCap) == 0 || len(v.SealedReply) == 0 {
		return nil, fmt.Errorf("%w: VoucherInductReply without a reply", ErrWrongReply)
	}
	return v, nil
}

// VoucherOpen opens sealedReply with the joiner's secret key. No mixnet
// traffic.
func (c *Client) VoucherOpen(ctx context.Context, secretKey, sealedReply, messageWriteCap []byte) (*VoucherOpenReply, error) {
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{VoucherOpen: &VoucherOpen{QueryID: id, VoucherSecretKey: secretKey, SealedReply: sealedReply, MessageWriteCap: messageWriteCap}})
	if err != nil {
		return nil, err
	}
	v := r.VoucherOpenReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	if len(v.MutatedMessageWriteCap) == 0 {
		return nil, fmt.Errorf("%w: VoucherOpenReply without a write cap", ErrWrongReply)
	}
	return v, nil
}

// VoucherDeriveStream derives the VoucherStream write and read caps from a
// Voucher. No mixnet traffic.
func (c *Client) VoucherDeriveStream(ctx context.Context, voucher []byte) (*VoucherDeriveStreamReply, error) {
	id, err := newQueryID()
	if err != nil {
		return nil, err
	}
	r, err := c.call(ctx, id, &Request{VoucherDeriveStream: &VoucherDeriveStream{QueryID: id, Voucher: voucher}})
	if err != nil {
		return nil, err
	}
	v := r.VoucherDeriveStreamReply
	if v == nil {
		return nil, ErrWrongReply
	}
	if err := thinError(v.ErrorCode); err != nil {
		return nil, err
	}
	if len(v.VoucherWriteCap) == 0 || len(v.VoucherReadCap) == 0 {
		return nil, fmt.Errorf("%w: VoucherDeriveStreamReply without caps", ErrWrongReply)
	}
	return v, nil
}
