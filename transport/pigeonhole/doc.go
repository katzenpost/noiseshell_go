//go:build pigeonhole

// Package pigeonhole is the experimental transport over Katzenpost
// Pigeonhole (PLAN sections 3.1 and 10, phase 4c; research/05 section 1;
// spec section 13), built on pigeonhole_protocols' Go service framework
// (go/pigeonservice, layer-0 v0, which katzenpost's voucher router and
// service directory plugins speak), reached through a local kpclientd by
// way of katzenpost's client/thin. It is built only with -tags pigeonhole.
// It implements transport.Conn as a byte stream (D9): the boxes beneath
// are hidden.
//
// noiseshd's listener is a pigeonservice.Service: its key, generated on
// first use, lives in the listener's directory under the state directory
// with the framework's database; it links with every voucher router in
// the PKI, advertises its descriptor in every service directory, and
// accepts the sessions clients open. Its service id, the BLAKE2b-256 hash
// of its public key, is the address clients dial: noisesh looks the
// descriptor up in the directories, mints a contact voucher, routes it
// sealed to the service through one of its routers and waits for the
// service to induct it (pigeonservice.Dial). Each connection is one
// framework session, and the session ends when the connection closes.
//
// Over a session each box is in the form of pigeonhole_protocols'
// protocols/stream, as its ph tool and the Rust implementation carry a
// byte stream: a flags byte, bit 0 set on the sender's last box, then
// data. Caps().RecordSizeHint is one box of data; RTTHint is 30 s.
//
// The mixnet behind the transport is katzenpost's common.Pigeonhole: the
// thin client to kpclientd in production, the in-memory phtest.Network in
// tests, with the framework's routers and directory in-process.
package pigeonhole
