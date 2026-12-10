//go:build pigeonhole

package thintest

import (
	"errors"

	"github.com/katzenpost/hpqc/voucher"

	"github.com/katzenpost/noiseshell_go/thinclient"
)

// The Contact Voucher requests are pure cryptography, served as kpclientd
// serves them (katzenpost client/voucher.go): from hpqc/voucher, with
// fresh randomness and no mixnet traffic.

// voucherErrorCode maps an hpqc/voucher error as the daemon does.
func voucherErrorCode(err error) uint8 {
	switch {
	case errors.Is(err, voucher.ErrVoucherHashMismatch):
		return thinclient.ThinClientErrorVoucherHashMismatch
	case errors.Is(err, voucher.ErrSignatureVerificationFailed):
		return thinclient.ThinClientErrorVoucherSignatureInvalid
	case errors.Is(err, voucher.ErrSealOpenFailed):
		return thinclient.ThinClientErrorVoucherSealOpenFailed
	}
	return thinclient.ThinClientErrorInvalidRequest
}

func voucherMint(q *thinclient.VoucherMint) *thinclient.VoucherMintReply {
	r := &thinclient.VoucherMintReply{QueryID: q.QueryID}
	mint := voucher.VoucherMintCompact
	if q.Form == thinclient.VoucherFormLong {
		mint = voucher.VoucherMintLong
	}
	m, err := mint(q.MessageWriteCap, q.DisplayName, nil)
	if err != nil {
		r.ErrorCode = voucherErrorCode(err)
		return r
	}
	r.Voucher, r.VoucherPayload, r.VoucherWriteCap, r.VoucherReadCap = m.Voucher, m.VoucherPayload, m.VoucherWriteCap, m.VoucherReadCap
	r.VoucherSecretKey, r.VoucherPublicKey = m.VoucherSecretKey, m.VoucherPublicKey
	return r
}

func voucherInduct(q *thinclient.VoucherInduct) *thinclient.VoucherInductReply {
	r := &thinclient.VoucherInductReply{QueryID: q.QueryID}
	i, err := voucher.VoucherInduct(q.Voucher, q.VoucherPayload, q.WhoReply, nil, nil)
	if err != nil {
		r.ErrorCode = voucherErrorCode(err)
		return r
	}
	r.DisplayName, r.MutatedMessageReadCap, r.SealedReply = i.DisplayName, i.MutatedMessageReadCap, i.SealedReply
	r.VoucherWriteCap, r.VoucherReadCap, r.Salt = i.VoucherWriteCap, i.VoucherReadCap, i.Salt
	return r
}

func voucherOpen(q *thinclient.VoucherOpen) *thinclient.VoucherOpenReply {
	r := &thinclient.VoucherOpenReply{QueryID: q.QueryID}
	o, err := voucher.VoucherOpenReply(q.VoucherSecretKey, q.SealedReply, q.MessageWriteCap)
	if err != nil {
		r.ErrorCode = voucherErrorCode(err)
		return r
	}
	r.WhoReply, r.Salt, r.MutatedMessageWriteCap = o.WhoReply, o.Salt, o.MutatedMessageWriteCap
	return r
}

func voucherDeriveStream(q *thinclient.VoucherDeriveStream) *thinclient.VoucherDeriveStreamReply {
	r := &thinclient.VoucherDeriveStreamReply{QueryID: q.QueryID}
	s, err := voucher.DeriveVoucherStream(q.Voucher)
	if err != nil {
		r.ErrorCode = voucherErrorCode(err)
		return r
	}
	r.VoucherWriteCap, r.VoucherReadCap = s.VoucherWriteCap, s.VoucherReadCap
	return r
}
