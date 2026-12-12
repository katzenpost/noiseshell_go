//go:build pigeonhole

// Package pigeonhole is the experimental transport over Katzenpost
// Pigeonhole streams (PLAN sections 3.1 and 10, phase 4c; research/05
// section 1; spec section 13), reached through a local kpclientd by way of
// katzenpost's client/thin. It is built only with -tags pigeonhole. It
// implements transport.Conn as a byte stream (D9): the boxes beneath are
// hidden.
//
// Clients reach a server with Contact Vouchers (hpqc/voucher), one per
// client: the operator mints one (MintVoucher), noiseshd publishing its
// payload in box 0 of the voucher's rendezvous stream, and hands its code
// to the user out of band; the client's first Dial redeems it (induct:
// read box 0, seal a reply naming the client's stream, write it from box
// 1), and the listener, waiting on the reply, opens it. What both sides
// then hold is a link, two streams that no third party can name: the
// client's, whose read capability went sealed to the voucher's key, and
// the server's, moved by a salt sealed the same way. The handshake is
// ported from katzenpost pigeonservice/voucher_router handshake.go, with
// the reply framing of hpqc/voucher and katzenqt1 (voucher.go).
//
// Connections run over a link one after another. Each box is a u32be
// connection number, a u16be length, the data and zero padding; the
// client numbers its connections, readers skip boxes of earlier ones, and
// the listener takes a higher number as a new connection. Caps().
// RecordSizeHint is one box of data; RTTHint is 30 s.
//
// Pending vouchers, links (capabilities, indices and the last connection
// number, saved after every box) and revocation markers persist through a
// StateStore: a directory tree of files, or memory in tests. The mixnet
// behind the transport is the Pigeonhole interface: the thin client to
// kpclientd in production, an in-memory network in tests.
package pigeonhole
