//go:build pigeonhole

package thinclient_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/katzenpost/hpqc/bacap"

	"github.com/katzenpost/noiseshell_go/thinclient"
)

// TestVoucherCalls runs the four Contact Voucher calls through the fake
// daemon (which serves them from hpqc/voucher, as kpclientd does): mint,
// derive, induct and open agree on the joiner's stream, in both forms.
func TestVoucherCalls(t *testing.T) {
	_, c := daemon(t, nil)
	for _, form := range []uint8{thinclient.VoucherFormDefault, thinclient.VoucherFormLong} {
		wc, _, _, err := c.NewKeypair(ctx(t), seed(t))
		if err != nil {
			t.Fatal(err)
		}
		wcb, _ := wc.MarshalBinary()
		m, err := c.VoucherMint(ctx(t), wcb, "joiner", form)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Voucher) != 32 || len(m.VoucherPayload) == 0 {
			t.Fatalf("form %d: mint %+v", form, m)
		}
		s, err := c.VoucherDeriveStream(ctx(t), m.Voucher)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s.VoucherWriteCap, m.VoucherWriteCap) || !bytes.Equal(s.VoucherReadCap, m.VoucherReadCap) {
			t.Fatalf("form %d: derived stream differs from the minted one", form)
		}
		i, err := c.VoucherInduct(ctx(t), m.Voucher, m.VoucherPayload, []byte("who"))
		if err != nil {
			t.Fatal(err)
		}
		if i.DisplayName != "joiner" {
			t.Fatalf("display name %q", i.DisplayName)
		}
		o, err := c.VoucherOpen(ctx(t), m.VoucherSecretKey, i.SealedReply, wcb)
		if err != nil {
			t.Fatal(err)
		}
		if string(o.WhoReply) != "who" || !bytes.Equal(o.Salt, i.Salt) {
			t.Fatalf("form %d: opened %q", form, o.WhoReply)
		}
		// The mutated write cap writes what the mutated read cap reads.
		mwc, err := bacap.NewWriteCapFromBytes(o.MutatedMessageWriteCap)
		if err != nil {
			t.Fatal(err)
		}
		mrc, err := bacap.ReadCapFromBytes(i.MutatedMessageReadCap)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := mwc.DeriveBoxID(mwc.GetMessageBoxIndex())
		b, _ := mrc.DeriveBoxID(mrc.GetMessageBoxIndex())
		if !bytes.Equal(a.Bytes(), b.Bytes()) {
			t.Fatalf("form %d: mutated caps disagree", form)
		}
		// A payload that does not hash to the voucher is refused with the
		// daemon's error code.
		bad := append(bytes.Clone(m.VoucherPayload[:len(m.VoucherPayload)-1]), m.VoucherPayload[len(m.VoucherPayload)-1]^1)
		var te thinclient.ThinError
		if _, err := c.VoucherInduct(ctx(t), m.Voucher, bad, []byte("who")); !errors.As(err, &te) || uint8(te) != thinclient.ThinClientErrorVoucherHashMismatch {
			t.Fatalf("tampered payload: %v", err)
		}
		if _, err := c.VoucherOpen(ctx(t), m.VoucherSecretKey, []byte("not sealed"), wcb); !errors.As(err, &te) {
			t.Fatalf("bad seal: %v", err)
		}
	}
}
