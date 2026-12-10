//go:build pigeonhole

package thinclient

import (
	"errors"
	"fmt"
)

// Errors of the connection.
var (
	// ErrClosed: the client was closed, or the daemon's socket ended.
	ErrClosed = errors.New("thinclient: connection closed")
	// ErrIncompatibleDaemon: the daemon's handshake did not carry the
	// geometries this protocol version expects.
	ErrIncompatibleDaemon = errors.New("thinclient: daemon sent no geometry in its ConnectionStatusEvent (incompatible daemon)")
	// ErrHandshake: the daemon did not send what the handshake expected.
	ErrHandshake = errors.New("thinclient: handshake failed")
	// ErrFrameTooLarge: a frame's length prefix exceeds MaxMessageSize.
	ErrFrameTooLarge = errors.New("thinclient: frame larger than MaxMessageSize")
	// ErrWrongReply: a reply with our QueryID was of another kind.
	ErrWrongReply = errors.New("thinclient: reply of the wrong kind")
	// ErrBadArgument: a nil capability, index or hash, or a seed of the
	// wrong length.
	ErrBadArgument = errors.New("thinclient: bad argument")
)

// ThinError is a reply's non-zero ErrorCode in the thin client namespace.
type ThinError uint8

func (e ThinError) Error() string { return "kpclientd: " + ThinErrorString(uint8(e)) }

// ReplicaError is a replica's error code: the ErrorCode of a
// StartResendingEncryptedMessageReply when it is 1 to 11, or the
// ReplicaErrorCode of a StartResendingCopyCommandReply.
type ReplicaError uint8

func (e ReplicaError) Error() string { return "replica: " + ReplicaErrorString(uint8(e)) }

// Sentinels for the outcomes callers distinguish; they compare equal with
// errors.Is to the typed codes.
var (
	// ErrBoxIDNotFound: the box has not been written (a read with
	// NoRetryOnBoxIDNotFound, or retries exhausted).
	ErrBoxIDNotFound error = ReplicaError(ReplicaErrorBoxIDNotFound)
	// ErrTombstone: the box was tombstoned by its owner.
	ErrTombstone error = ReplicaError(ReplicaErrorTombstone)
	// ErrBoxAlreadyExists: a write with NoIdempotentBoxAlreadyExists found
	// the box written.
	ErrBoxAlreadyExists error = ReplicaError(ReplicaErrorBoxAlreadyExists)
	// ErrCancelled: the operation was cancelled with a Cancel request.
	ErrCancelled error = ThinError(ThinClientErrorStartResendingCancelled)
	// ErrCopyCommandFailed: the courier reported the copy failed.
	ErrCopyCommandFailed error = ThinError(ThinClientErrorCopyCommandFailed)
)

// thinError maps a reply's ErrorCode to an error, nil for success.
func thinError(code uint8) error {
	if code == ThinClientSuccess {
		return nil
	}
	return ThinError(code)
}

// resendError maps a StartResendingEncryptedMessageReply's ErrorCode: a
// replica code when 1 to 11, a thin client code above.
func resendError(code uint8) error {
	switch {
	case code == ThinClientSuccess:
		return nil
	case code <= replicaErrorMax:
		return ReplicaError(code)
	}
	return ThinError(code)
}

// copyCommandError maps a StartResendingCopyCommandReply.
func copyCommandError(r *StartResendingCopyCommandReply) error {
	if r.ErrorCode != ThinClientErrorCopyCommandFailed {
		return thinError(r.ErrorCode)
	}
	if r.ReplicaErrorCode != ReplicaSuccess {
		return fmt.Errorf("%w: %w (failed envelope index %d)", ErrCopyCommandFailed, ReplicaError(r.ReplicaErrorCode), r.FailedEnvelopeIndex)
	}
	return fmt.Errorf("%w: no replica reply (failed envelope index %d)", ErrCopyCommandFailed, r.FailedEnvelopeIndex)
}

// ThinErrorString names a thin client error code as upstream does.
func ThinErrorString(code uint8) string {
	if int(code) < len(thinErrorStrings) {
		return thinErrorStrings[code]
	}
	return fmt.Sprintf("Unknown thin client error code: %d", code)
}

var thinErrorStrings = [...]string{
	ThinClientSuccess:                               "Success",
	ThinClientErrorConnectionLost:                   "Connection lost",
	ThinClientErrorTimeout:                          "Timeout",
	ThinClientErrorInvalidRequest:                   "Invalid request",
	ThinClientErrorInternalError:                    "Internal error",
	ThinClientErrorMaxRetries:                       "Maximum retries exceeded",
	ThinClientErrorInvalidChannel:                   "Invalid channel",
	ThinClientErrorChannelNotFound:                  "Channel not found",
	ThinClientErrorPermissionDenied:                 "Permission denied",
	ThinClientErrorInvalidPayload:                   "Invalid payload",
	ThinClientErrorServiceUnavailable:               "Service unavailable",
	ThinClientErrorDuplicateCapability:              "Duplicate capability",
	ThinClientErrorCourierCacheCorruption:           "Courier cache corruption",
	ThinClientPropagationError:                      "Propagation error",
	ThinClientErrorInvalidWriteCapability:           "Invalid write capability",
	ThinClientErrorInvalidReadCapability:            "Invalid read capability",
	ThinClientErrorInvalidResumeWriteChannelRequest: "Invalid resume write channel request",
	ThinClientErrorInvalidResumeReadChannelRequest:  "Invalid resume read channel request",
	ThinClientImpossibleHashError:                   "Impossible hash error",
	ThinClientImpossibleNewWriteCapError:            "Failed to create new write capability",
	ThinClientImpossibleNewStatefulWriterError:      "Failed to create new stateful writer",
	ThinClientCapabilityAlreadyInUse:                "Capability already in use",
	ThinClientErrorMKEMDecryptionFailed:             "MKEM decryption failed",
	ThinClientErrorBACAPDecryptionFailed:            "BACAP decryption failed",
	ThinClientErrorStartResendingCancelled:          "Start resending cancelled",
	ThinClientErrorInvalidTombstoneSig:              "Invalid tombstone signature",
	ThinClientErrorCopyCommandFailed:                "Copy command failed",
	ThinClientErrorPayloadTooLarge:                  "Payload too large",
	ThinClientErrorVoucherHashMismatch:              "Voucher payload does not hash to the voucher",
	ThinClientErrorVoucherSignatureInvalid:          "Voucher signed please-add did not verify",
	ThinClientErrorVoucherSealOpenFailed:            "Voucher sealed reply could not be opened",
	ThinClientErrorCourierInvalidEnvelope:           "Courier rejected the envelope as malformed",
	ThinClientErrorCourierInvalidEpoch:              "Courier rejected the envelope: replica epoch outside tolerance window",
	ThinClientErrorIndexNotInChannel:                "Message box index is not on the capability's stream",
	ThinClientErrorIndexTooFar:                      "Message box index is too far ahead of the capability to check",
}

// ReplicaErrorString names a replica error code.
func ReplicaErrorString(code uint8) string {
	if int(code) < len(replicaErrorStrings) {
		return replicaErrorStrings[code]
	}
	return fmt.Sprintf("unknown replica error code: %d", code)
}

var replicaErrorStrings = [...]string{
	ReplicaSuccess:                "success",
	ReplicaErrorBoxIDNotFound:     "box ID not found",
	ReplicaErrorInvalidBoxID:      "invalid box ID",
	ReplicaErrorInvalidSignature:  "invalid signature",
	ReplicaErrorDatabaseFailure:   "database failure",
	ReplicaErrorInvalidPayload:    "invalid payload",
	ReplicaErrorStorageFull:       "storage full",
	ReplicaErrorInternalError:     "internal error",
	ReplicaErrorInvalidEpoch:      "invalid epoch",
	ReplicaErrorReplicationFailed: "replication failed",
	ReplicaErrorBoxAlreadyExists:  "box already exists",
	ReplicaErrorTombstone:         "tombstone",
}
