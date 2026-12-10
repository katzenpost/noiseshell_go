//go:build pigeonhole

package thinclient

import "time"

// Wire constants (client/thin/thin.go).
const (
	// QueryIDLength is the length of a request's QueryID.
	QueryIDLength = 16
	// SessionTokenLength is the length of a client instance token.
	SessionTokenLength = 16
	// SeedLength is the seed NewKeypair derives a capability from.
	SeedLength = 32
	// HashLength is an envelope or write-capability hash (BLAKE2b-256).
	HashLength = 32
	// LengthPrefixSize is the big-endian frame length before each message.
	LengthPrefixSize = 4
	// MaxMessageSize bounds one frame, as upstream does, so a bad length
	// prefix cannot drive the reader to allocate without limit.
	MaxMessageSize = 40 * 1024 * 1024
	// MaxHandshakeMessages is how many messages the handshake reads while
	// waiting for the one it expects.
	MaxHandshakeMessages = 16
)

// Timing.
const (
	// DefaultHandshakeTimeout bounds Dial when the context has no deadline.
	DefaultHandshakeTimeout = 2 * time.Minute
	// CancelTimeout bounds the cancel request sent when a caller gives up
	// on a mixnet operation.
	CancelTimeout = 10 * time.Second
)

// Address prefixes Dial understands; without one the address is a unix
// socket path.
const (
	AddrPrefixUnix = "unix:"
	AddrPrefixTCP  = "tcp:"
)

// Thin client error codes (client/thin/thin_messages.go): the ErrorCode of
// a reply, 0 for success.
const (
	ThinClientSuccess                               uint8 = 0
	ThinClientErrorConnectionLost                   uint8 = 1
	ThinClientErrorTimeout                          uint8 = 2
	ThinClientErrorInvalidRequest                   uint8 = 3
	ThinClientErrorInternalError                    uint8 = 4
	ThinClientErrorMaxRetries                       uint8 = 5
	ThinClientErrorInvalidChannel                   uint8 = 6
	ThinClientErrorChannelNotFound                  uint8 = 7
	ThinClientErrorPermissionDenied                 uint8 = 8
	ThinClientErrorInvalidPayload                   uint8 = 9
	ThinClientErrorServiceUnavailable               uint8 = 10
	ThinClientErrorDuplicateCapability              uint8 = 11
	ThinClientErrorCourierCacheCorruption           uint8 = 12
	ThinClientPropagationError                      uint8 = 13
	ThinClientErrorInvalidWriteCapability           uint8 = 14
	ThinClientErrorInvalidReadCapability            uint8 = 15
	ThinClientErrorInvalidResumeWriteChannelRequest uint8 = 16
	ThinClientErrorInvalidResumeReadChannelRequest  uint8 = 17
	ThinClientImpossibleHashError                   uint8 = 18
	ThinClientImpossibleNewWriteCapError            uint8 = 19
	ThinClientImpossibleNewStatefulWriterError      uint8 = 20
	ThinClientCapabilityAlreadyInUse                uint8 = 21
	ThinClientErrorMKEMDecryptionFailed             uint8 = 22
	ThinClientErrorBACAPDecryptionFailed            uint8 = 23
	ThinClientErrorStartResendingCancelled          uint8 = 24
	ThinClientErrorInvalidTombstoneSig              uint8 = 25
	ThinClientErrorCopyCommandFailed                uint8 = 26
	ThinClientErrorPayloadTooLarge                  uint8 = 27
	ThinClientErrorVoucherHashMismatch              uint8 = 28
	ThinClientErrorVoucherSignatureInvalid          uint8 = 29
	ThinClientErrorVoucherSealOpenFailed            uint8 = 30
	ThinClientErrorCourierInvalidEnvelope           uint8 = 31
	ThinClientErrorCourierInvalidEpoch              uint8 = 32
	ThinClientErrorIndexNotInChannel                uint8 = 33
	ThinClientErrorIndexTooFar                      uint8 = 34
)

// Replica error codes (katzenpost pigeonhole, as client/thin/pigeonhole.go
// maps them). A StartResendingEncryptedMessageReply's ErrorCode is one of
// these when it is 1 to 11, a thin client code above that; a
// StartResendingCopyCommandReply carries one in ReplicaErrorCode.
const (
	ReplicaSuccess                uint8 = 0
	ReplicaErrorBoxIDNotFound     uint8 = 1
	ReplicaErrorInvalidBoxID      uint8 = 2
	ReplicaErrorInvalidSignature  uint8 = 3
	ReplicaErrorDatabaseFailure   uint8 = 4
	ReplicaErrorInvalidPayload    uint8 = 5
	ReplicaErrorStorageFull       uint8 = 6
	ReplicaErrorInternalError     uint8 = 7
	ReplicaErrorInvalidEpoch      uint8 = 8
	ReplicaErrorReplicationFailed uint8 = 9
	ReplicaErrorBoxAlreadyExists  uint8 = 10
	ReplicaErrorTombstone         uint8 = 11
	// replicaErrorMax is the last replica code; a resend reply's ErrorCode
	// above it is a thin client code.
	replicaErrorMax = ReplicaErrorTombstone
)
