//go:build pigeonhole

package thinclient

import (
	"github.com/fxamacker/cbor/v2"
	"github.com/katzenpost/hpqc/bacap"
)

// The message types below mirror client/thin/thin_messages.go and
// client/thin/thin_events.go at katzenpost v0.0.113: same field names, same
// cbor tags, same field order (fxamacker/cbor encodes a struct's fields in
// declaration order, and the upstream test vectors are byte-exact only in
// that order). Fields this package has no use for are omitted from Request
// and Response (unknown map keys are ignored when decoding); the request
// and reply structs themselves are complete.

// Request is the client's message to the daemon: a map with one of these
// set. Upstream's Go client sends every key with null for the unset ones;
// this package, like the Rust and Python ports, sends only the set key,
// which the daemon's decoder reads identically.
type Request struct {
	SessionToken *SessionToken `cbor:"session_token,omitempty"`
	// ThinClose tells the daemon the client is disconnecting.
	ThinClose *ThinClose `cbor:"thin_close,omitempty"`

	NewKeypair                        *NewKeypair                        `cbor:"new_keypair,omitempty"`
	EncryptRead                       *EncryptRead                       `cbor:"encrypt_read,omitempty"`
	EncryptWrite                      *EncryptWrite                      `cbor:"encrypt_write,omitempty"`
	StartResendingEncryptedMessage    *StartResendingEncryptedMessage    `cbor:"start_resending_encrypted_message,omitempty"`
	CancelResendingEncryptedMessage   *CancelResendingEncryptedMessage   `cbor:"cancel_resending_encrypted_message,omitempty"`
	StartResendingCopyCommand         *StartResendingCopyCommand         `cbor:"start_resending_copy_command,omitempty"`
	CancelResendingCopyCommand        *CancelResendingCopyCommand        `cbor:"cancel_resending_copy_command,omitempty"`
	NextMessageBoxIndex               *NextMessageBoxIndex               `cbor:"next_message_box_index,omitempty"`
	CreateCourierEnvelopesFromPayload *CreateCourierEnvelopesFromPayload `cbor:"create_courier_envelopes_from_payload,omitempty"`

	// The Contact Voucher requests (voucher.go).
	VoucherMint         *VoucherMint         `cbor:"voucher_mint,omitempty"`
	VoucherInduct       *VoucherInduct       `cbor:"voucher_induct,omitempty"`
	VoucherOpen         *VoucherOpen         `cbor:"voucher_open,omitempty"`
	VoucherDeriveStream *VoucherDeriveStream `cbor:"voucher_derive_stream,omitempty"`
}

// Response is the daemon's message to the client: a map with one of these
// set. The daemon's other reply and event kinds are not decoded.
type Response struct {
	SessionTokenReply *SessionTokenReply `cbor:"session_token_reply"`
	// ShutdownEvent precedes the daemon closing the socket.
	ShutdownEvent         *ShutdownEvent         `cbor:"shutdown_event"`
	ConnectionStatusEvent *ConnectionStatusEvent `cbor:"connection_status_event"`
	NewPKIDocumentEvent   *NewPKIDocumentEvent   `cbor:"new_pki_document_event"`

	NewKeypairReply                        *NewKeypairReply                        `cbor:"new_keypair_reply"`
	EncryptReadReply                       *EncryptReadReply                       `cbor:"encrypt_read_reply"`
	EncryptWriteReply                      *EncryptWriteReply                      `cbor:"encrypt_write_reply"`
	StartResendingEncryptedMessageReply    *StartResendingEncryptedMessageReply    `cbor:"start_resending_encrypted_message_reply"`
	CancelResendingEncryptedMessageReply   *CancelResendingEncryptedMessageReply   `cbor:"cancel_resending_encrypted_message_reply"`
	StartResendingCopyCommandReply         *StartResendingCopyCommandReply         `cbor:"start_resending_copy_command_reply"`
	CancelResendingCopyCommandReply        *CancelResendingCopyCommandReply        `cbor:"cancel_resending_copy_command_reply"`
	NextMessageBoxIndexReply               *NextMessageBoxIndexReply               `cbor:"next_message_box_index_reply"`
	CreateCourierEnvelopesFromPayloadReply *CreateCourierEnvelopesFromPayloadReply `cbor:"create_courier_envelopes_from_payload_reply"`

	VoucherMintReply         *VoucherMintReply         `cbor:"voucher_mint_reply"`
	VoucherInductReply       *VoucherInductReply       `cbor:"voucher_induct_reply"`
	VoucherOpenReply         *VoucherOpenReply         `cbor:"voucher_open_reply"`
	VoucherDeriveStreamReply *VoucherDeriveStreamReply `cbor:"voucher_derive_stream_reply"`
}

// QueryID correlates a request with its reply.
type QueryID = [QueryIDLength]byte

// queryID returns the QueryID a reply carries, and whether the response is
// a reply at all (events have none).
func (r *Response) queryID() (*QueryID, bool) {
	switch {
	case r.NewKeypairReply != nil:
		return r.NewKeypairReply.QueryID, true
	case r.EncryptReadReply != nil:
		return r.EncryptReadReply.QueryID, true
	case r.EncryptWriteReply != nil:
		return r.EncryptWriteReply.QueryID, true
	case r.StartResendingEncryptedMessageReply != nil:
		return r.StartResendingEncryptedMessageReply.QueryID, true
	case r.CancelResendingEncryptedMessageReply != nil:
		return r.CancelResendingEncryptedMessageReply.QueryID, true
	case r.StartResendingCopyCommandReply != nil:
		return r.StartResendingCopyCommandReply.QueryID, true
	case r.CancelResendingCopyCommandReply != nil:
		return r.CancelResendingCopyCommandReply.QueryID, true
	case r.NextMessageBoxIndexReply != nil:
		return r.NextMessageBoxIndexReply.QueryID, true
	case r.CreateCourierEnvelopesFromPayloadReply != nil:
		return r.CreateCourierEnvelopesFromPayloadReply.QueryID, true
	case r.VoucherMintReply != nil:
		return r.VoucherMintReply.QueryID, true
	case r.VoucherInductReply != nil:
		return r.VoucherInductReply.QueryID, true
	case r.VoucherOpenReply != nil:
		return r.VoucherOpenReply.QueryID, true
	case r.VoucherDeriveStreamReply != nil:
		return r.VoucherDeriveStreamReply.QueryID, true
	}
	return nil, false
}

// Handshake and lifecycle messages.

// SessionToken is the client's first request: its instance token, by which
// the daemon recognises a reconnecting client.
type SessionToken struct {
	ClientInstanceToken [SessionTokenLength]byte `cbor:"client_instance_token"`
}

// SessionTokenReply answers a SessionToken.
type SessionTokenReply struct {
	AppID   []byte `cbor:"app_id"`
	Resumed bool   `cbor:"resumed"`
}

// ThinClose tells the daemon the client is disconnecting.
type ThinClose struct{}

// ShutdownEvent is sent when the daemon is shutting down.
type ShutdownEvent struct{}

// ConnectionStatusEvent reports the daemon's own connection to the mixnet;
// the first one, sent on connect, carries the geometries.
type ConnectionStatusEvent struct {
	IsConnected bool `cbor:"is_connected"`
	// Err is an error value upstream; it is null on the wire whenever the
	// daemon has nothing to report, and kept raw here.
	Err                cbor.RawMessage          `cbor:"err"`
	InstanceToken      [SessionTokenLength]byte `cbor:"instance_token"`
	SphinxGeometry     *SphinxGeometry          `cbor:"sphinx_geometry"`
	PigeonholeGeometry *PigeonholeGeometry      `cbor:"pigeonhole_geometry"`
}

// NewPKIDocumentEvent carries the current PKI document, stripped of its
// signatures, as CBOR; it is empty when the daemon has none yet.
type NewPKIDocumentEvent struct {
	Payload []byte `cbor:"payload"`
}

// SphinxGeometry mirrors core/sphinx/geo.Geometry, which has no cbor tags:
// the keys are the Go field names.
type SphinxGeometry struct {
	PacketLength                int
	NrHops                      int
	HeaderLength                int
	RoutingInfoLength           int
	PerHopRoutingInfoLength     int
	SURBLength                  int
	SphinxPlaintextHeaderLength int
	PayloadTagLength            int
	ForwardPayloadLength        int
	UserForwardPayloadLength    int
	NextNodeHopLength           int
	SPRPKeyMaterialLength       int
	NIKEName                    string
	KEMName                     string
}

// PigeonholeGeometry mirrors pigeonhole/geo.Geometry (no cbor tags).
// MaxPlaintextPayloadLength is the largest plaintext one box holds.
type PigeonholeGeometry struct {
	MaxPlaintextPayloadLength    int
	CourierQueryReadLength       int
	CourierQueryWriteLength      int
	CourierQueryReplyReadLength  int
	CourierQueryReplyWriteLength int
	NIKEName                     string
	SignatureSchemeName          string
}

// Pigeonhole requests.

// NewKeypair asks for a write capability, its read capability and first
// index derived from Seed (SeedLength bytes). No mixnet traffic.
type NewKeypair struct {
	QueryID *QueryID `cbor:"query_id"`
	Seed    []byte   `cbor:"seed"`
}

// EncryptRead asks for the courier envelope that reads one box. No mixnet
// traffic.
type EncryptRead struct {
	QueryID         *QueryID               `cbor:"query_id"`
	ReadCap         *bacap.ReadCap         `cbor:"read_cap"`
	MessageBoxIndex *bacap.MessageBoxIndex `cbor:"message_box_index"`
}

// EncryptWrite asks for the courier envelope that writes Plaintext to one
// box; an empty Plaintext is a tombstone. No mixnet traffic.
type EncryptWrite struct {
	QueryID         *QueryID               `cbor:"query_id"`
	Plaintext       []byte                 `cbor:"plaintext"`
	WriteCap        *bacap.WriteCap        `cbor:"write_cap"`
	MessageBoxIndex *bacap.MessageBoxIndex `cbor:"message_box_index"`
}

// StartResendingEncryptedMessage sends an envelope from EncryptRead or
// EncryptWrite through the mixnet with ARQ and replies when the operation
// completes, fails or is cancelled. ReadCap is set for a read (with
// MessageBoxIndex in binary form), WriteCap for a write.
type StartResendingEncryptedMessage struct {
	QueryID            *QueryID          `cbor:"query_id"`
	ReadCap            *bacap.ReadCap    `cbor:"read_cap"`
	WriteCap           *bacap.WriteCap   `cbor:"write_cap"`
	MessageBoxIndex    []byte            `cbor:"message_box_index"`
	ReplyIndex         *uint8            `cbor:"reply_index,omitempty"`
	EnvelopeDescriptor []byte            `cbor:"envelope_descriptor"`
	MessageCiphertext  []byte            `cbor:"message_ciphertext"`
	EnvelopeHash       *[HashLength]byte `cbor:"envelope_hash"`
	// NoRetryOnBoxIDNotFound makes a read of an unwritten box fail at
	// once with ReplicaErrorBoxIDNotFound instead of retrying.
	NoRetryOnBoxIDNotFound bool `cbor:"no_retry_on_box_id_not_found,omitempty"`
	// NoIdempotentBoxAlreadyExists makes a write of an existing box fail
	// with ReplicaErrorBoxAlreadyExists instead of succeeding.
	NoIdempotentBoxAlreadyExists bool `cbor:"no_idempotent_box_already_exists,omitempty"`
}

// CancelResendingEncryptedMessage stops the resend named by its envelope
// hash; the pending StartResendingEncryptedMessage then fails with
// ThinClientErrorStartResendingCancelled.
type CancelResendingEncryptedMessage struct {
	QueryID      *QueryID          `cbor:"query_id"`
	EnvelopeHash *[HashLength]byte `cbor:"envelope_hash"`
}

// StartResendingCopyCommand has a courier copy the envelopes written to the
// temporary stream of WriteCap to their destinations, with ARQ.
type StartResendingCopyCommand struct {
	QueryID             *QueryID          `cbor:"query_id"`
	WriteCap            *bacap.WriteCap   `cbor:"write_cap"`
	CourierIdentityHash *[HashLength]byte `cbor:"courier_identity_hash,omitempty"`
	CourierQueueID      []byte            `cbor:"courier_queue_id,omitempty"`
}

// CancelResendingCopyCommand stops the copy command named by the BLAKE2b
// hash of its write capability's binary form.
type CancelResendingCopyCommand struct {
	QueryID      *QueryID          `cbor:"query_id"`
	WriteCapHash *[HashLength]byte `cbor:"write_cap_hash"`
}

// NextMessageBoxIndex asks the daemon for the index after MessageBoxIndex.
type NextMessageBoxIndex struct {
	QueryID         *QueryID               `cbor:"query_id"`
	MessageBoxIndex *bacap.MessageBoxIndex `cbor:"message_box_index"`
}

// CreateCourierEnvelopesFromPayload packs Payload into copy-stream
// envelopes for the destination stream, to be written to a temporary
// stream and copied with StartResendingCopyCommand. No mixnet traffic.
type CreateCourierEnvelopesFromPayload struct {
	QueryID        *QueryID               `cbor:"query_id"`
	Payload        []byte                 `cbor:"payload"`
	DestWriteCap   *bacap.WriteCap        `cbor:"dest_write_cap"`
	DestStartIndex *bacap.MessageBoxIndex `cbor:"dest_start_index"`
	IsStart        bool                   `cbor:"is_start"`
	IsLast         bool                   `cbor:"is_last"`
}

// Pigeonhole replies. Each echoes the request's QueryID and carries an
// ErrorCode, ThinClientSuccess when the operation succeeded.

// NewKeypairReply answers NewKeypair.
type NewKeypairReply struct {
	QueryID           *QueryID               `cbor:"query_id"`
	WriteCap          *bacap.WriteCap        `cbor:"write_cap"`
	ReadCap           *bacap.ReadCap         `cbor:"read_cap"`
	FirstMessageIndex *bacap.MessageBoxIndex `cbor:"first_message_index"`
	ErrorCode         uint8                  `cbor:"error_code"`
}

// EncryptReadReply answers EncryptRead.
type EncryptReadReply struct {
	QueryID             *QueryID               `cbor:"query_id"`
	MessageCiphertext   []byte                 `cbor:"message_ciphertext"`
	EnvelopeDescriptor  []byte                 `cbor:"envelope_descriptor"`
	EnvelopeHash        *[HashLength]byte      `cbor:"envelope_hash"`
	NextMessageBoxIndex *bacap.MessageBoxIndex `cbor:"next_message_box_index"`
	ErrorCode           uint8                  `cbor:"error_code"`
}

// EncryptWriteReply answers EncryptWrite.
type EncryptWriteReply struct {
	QueryID             *QueryID               `cbor:"query_id"`
	MessageCiphertext   []byte                 `cbor:"message_ciphertext"`
	EnvelopeDescriptor  []byte                 `cbor:"envelope_descriptor"`
	EnvelopeHash        *[HashLength]byte      `cbor:"envelope_hash"`
	NextMessageBoxIndex *bacap.MessageBoxIndex `cbor:"next_message_box_index"`
	ErrorCode           uint8                  `cbor:"error_code"`
}

// StartResendingEncryptedMessageReply answers StartResendingEncryptedMessage:
// for a read, Plaintext is the box's content. ErrorCode is a replica code
// when 1 to 11 and a thin client code above that.
type StartResendingEncryptedMessageReply struct {
	QueryID             *QueryID          `cbor:"query_id"`
	Plaintext           []byte            `cbor:"plaintext"`
	ErrorCode           uint8             `cbor:"error_code"`
	CourierIdentityHash *[HashLength]byte `cbor:"courier_identity_hash"`
	CourierQueueID      []byte            `cbor:"courier_queue_id"`
}

// CancelResendingEncryptedMessageReply answers CancelResendingEncryptedMessage.
type CancelResendingEncryptedMessageReply struct {
	QueryID   *QueryID `cbor:"query_id"`
	ErrorCode uint8    `cbor:"error_code"`
}

// StartResendingCopyCommandReply answers StartResendingCopyCommand; with
// ThinClientErrorCopyCommandFailed the replica's code and the 1-based
// index of the failed envelope may follow.
type StartResendingCopyCommandReply struct {
	QueryID             *QueryID `cbor:"query_id"`
	ErrorCode           uint8    `cbor:"error_code"`
	ReplicaErrorCode    uint8    `cbor:"replica_error_code,omitempty"`
	FailedEnvelopeIndex uint64   `cbor:"failed_envelope_index,omitempty"`
}

// CancelResendingCopyCommandReply answers CancelResendingCopyCommand.
type CancelResendingCopyCommandReply struct {
	QueryID   *QueryID `cbor:"query_id"`
	ErrorCode uint8    `cbor:"error_code"`
}

// NextMessageBoxIndexReply answers NextMessageBoxIndex.
type NextMessageBoxIndexReply struct {
	QueryID             *QueryID               `cbor:"query_id"`
	NextMessageBoxIndex *bacap.MessageBoxIndex `cbor:"next_message_box_index"`
	ErrorCode           uint8                  `cbor:"error_code"`
}

// CreateCourierEnvelopesFromPayloadReply answers
// CreateCourierEnvelopesFromPayload: the envelopes to write to a temporary
// stream, one per box, and the destination index after the payload.
type CreateCourierEnvelopesFromPayloadReply struct {
	QueryID       *QueryID               `cbor:"query_id"`
	Envelopes     [][]byte               `cbor:"envelopes"`
	NextDestIndex *bacap.MessageBoxIndex `cbor:"next_dest_index"`
	ErrorCode     uint8                  `cbor:"error_code"`
}
