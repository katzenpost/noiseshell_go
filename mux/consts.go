package mux

import "time"

const (
	// ControlStreamID is the nativemux stream that carries control frames.
	ControlStreamID uint64 = 0

	// InitialWindow is the inbandmux per-channel per-direction credit
	// window at open (the OpenSSH number).
	InitialWindow = 2 * 1024 * 1024
	// CreditThresholdDivisor: a reader sends credit back once it has
	// consumed InitialWindow/CreditThresholdDivisor bytes.
	CreditThresholdDivisor = 2

	// Coalescer send clock, after mosh's client send clock: a fraction of
	// the RTT, clamped, plus a short collection delay after the first new
	// byte. The ceiling is derived from the transport's RTTHint and is
	// deliberately not one global constant (PLAN section 3.3a); FlushCeilingBase
	// is the clamp mosh uses and applies to RTTHints at or below it.
	FlushRTTNumerator   = 1
	FlushRTTDenominator = 2
	FlushFloor          = 20 * time.Millisecond
	FlushCeilingBase    = 250 * time.Millisecond
	CollectionDelay     = 8 * time.Millisecond

	// PriorityType is the channel type whose frames an in-band coalescer
	// sends ahead of every other channel's (phase 5a, PLAN 3.4): the
	// interactive session, so a keystroke or a shell's output is never
	// queued behind a file transfer's bulk data. It is channel.TypeSession,
	// spelled here because channel imports mux.
	PriorityType = "session"

	// IncomingQueue bounds opens awaiting Accept; beyond it the mux
	// answers open_err OpenErrResource.
	IncomingQueue = 64
	// RequestQueue bounds unanswered requests per channel; beyond it the
	// mux answers ok=false.
	RequestQueue = 16

	// RekeyAfterBytes is the plaintext budget of a send cipher state before
	// the mux appends a rekey frame and rekeys (PLAN section 3.2); far below
	// the nonce limit. RekeyInterval is the time budget added in phase 2: a
	// stream that has sent anything rekeys at least this often.
	RekeyAfterBytes = 1 << 30
	RekeyInterval   = time.Hour

	// Open error codes (the open_err code field).
	OpenErrUnknownType uint32 = 1
	OpenErrRefused     uint32 = 2
	OpenErrResource    uint32 = 3
)
