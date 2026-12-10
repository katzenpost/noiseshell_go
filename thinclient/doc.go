//go:build pigeonhole

// Package thinclient is a minimal client for kpclientd, the Katzenpost
// client daemon, speaking the daemon's thin-client wire protocol over its
// unix (or TCP) socket. It replaces an import of the katzenpost monorepo's
// client/thin package, which brought a terminal UI toolkit, prometheus,
// protobuf and websocket libraries into every noisesh binary (PLAN 13), and
// implements only what the pigeonhole transport needs: the connection
// handshake, request/response correlation, the Pigeonhole primitives and
// the Contact Voucher requests. Like the transport, it is built only with
// -tags pigeonhole.
//
// # Wire protocol
//
// This package mirrors the pre-1.0 kpclientd protocol as of katzenpost
// v0.0.113 (github.com/katzenpost/katzenpost, client/thin). The canonical
// definitions are client/thin/thin_messages.go (Request, Response and the
// request types), client/thin/thin_events.go (the reply and event types),
// client/thin/thin.go (framing and handshake) and client/thin/pigeonhole.go
// (the Pigeonhole calls); the written spec is
// https://katzenpost.network/docs/specs/thinclient/ and the Rust, Python
// and Lean ports with their test vectors live at
// https://github.com/katzenpost/thin_client. The protocol is unversioned
// on the wire and changes between daemon releases; a daemon from another
// release may reject or misread these messages.
//
// Each message is a 4-byte big-endian length followed by one CBOR map: the
// client sends Request, the daemon sends Response. Both are maps with
// string keys named by the cbor struct tags here, which match upstream
// exactly; the daemon decodes with fxamacker/cbor, so a Request carrying
// only the one request it makes (as the Rust and Python ports send, and as
// this package sends) is read the same as the Go client's full map with
// null for every unset field. Capabilities and indices travel in hpqc's
// binary form (bacap.WriteCap, bacap.ReadCap and bacap.MessageBoxIndex are
// encoded as byte strings through their BinaryMarshaler).
//
// On connect the daemon sends a ConnectionStatusEvent (with the Sphinx and
// Pigeonhole geometries) and a NewPKIDocumentEvent; the client then sends a
// SessionToken naming its instance and receives a SessionTokenReply. From
// then on the client sends requests, each carrying a fresh 16-byte QueryID
// that its reply echoes; the daemon may interleave events at any time.
// Close sends ThinClose before closing the socket.
//
// # Messages implemented
//
// Requests: SessionToken, ThinClose, NewKeypair, EncryptRead, EncryptWrite,
// StartResendingEncryptedMessage, CancelResendingEncryptedMessage,
// StartResendingCopyCommand, CancelResendingCopyCommand,
// NextMessageBoxIndex, CreateCourierEnvelopesFromPayload, VoucherMint,
// VoucherInduct, VoucherOpen, VoucherDeriveStream (voucher.go; the daemon
// serves them from hpqc/voucher without mixnet traffic).
//
// Responses: SessionTokenReply, ShutdownEvent, ConnectionStatusEvent,
// NewPKIDocumentEvent and the reply to each request above. Other fields of
// the daemon's Response are ignored when decoding.
//
// The test vectors in testdata/vectors.json are copied from the thin_client
// repository; see the provenance field there.
package thinclient
