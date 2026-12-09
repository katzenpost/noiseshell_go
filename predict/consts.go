package predict

import "time"

// mosh's prediction constants (terminaloverlay.h, transportsender.h,
// network.h, stmclient.cc), research/04 part 1.
const (
	// SRTTTriggerLow and SRTTTriggerHigh switch adaptive display off and
	// on, compared with the send interval.
	SRTTTriggerLow  = 20 * time.Millisecond
	SRTTTriggerHigh = 30 * time.Millisecond
	// FlagTriggerLow and FlagTriggerHigh switch underlining off and on.
	FlagTriggerLow  = 50 * time.Millisecond
	FlagTriggerHigh = 80 * time.Millisecond
	// GlitchThreshold: a prediction pending this long shows predictions
	// whatever the round trip; GlitchFlagThreshold also underlines them.
	GlitchThreshold     = 250 * time.Millisecond
	GlitchFlagThreshold = 5000 * time.Millisecond
	// GlitchRepairCount quick confirmations, at least
	// GlitchRepairMinInterval apart, end a glitch.
	GlitchRepairCount       = 10
	GlitchRepairMinInterval = 150 * time.Millisecond

	// SendIntervalMin and SendIntervalMax clamp mosh's send interval,
	// SRTT/2.
	SendIntervalMin = 20 * time.Millisecond
	SendIntervalMax = 250 * time.Millisecond
	// InitialSRTT and InitialRTTVar are mosh's before any sample.
	InitialSRTT   = time.Second
	InitialRTTVar = 500 * time.Millisecond

	// PasteThreshold: input read in one chunk longer than this is a paste
	// and is not predicted (mosh 1.4).
	PasteThreshold = 100

	// TickInterval is how often the client re-checks pending predictions
	// for the glitch triggers while some are outstanding.
	TickInterval = 50 * time.Millisecond
)

// wideWidth is the number of cells a wide character covers.
const wideWidth = 2

// mosh's connectivity notice (terminaloverlay.h, NotificationEngine).
const (
	// ServerLateThreshold: with nothing heard from the server for longer,
	// the banner goes up.
	ServerLateThreshold = 6500 * time.Millisecond
	// BannerFormat is the banner, given the whole seconds of silence.
	BannerFormat = "noisesh: Last contact %d seconds ago."
)
