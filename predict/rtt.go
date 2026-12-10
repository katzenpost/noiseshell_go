package predict

import "time"

// RTT is mosh's smoothed round-trip estimator (RFC 6298 gains).
type RTT struct {
	srtt, rttvar time.Duration
	sampled      bool
}

// NewRTT starts at mosh's initial estimate.
func NewRTT() *RTT { return &RTT{srtt: InitialSRTT, rttvar: InitialRTTVar} }

// Sample folds in one round trip.
func (r *RTT) Sample(d time.Duration) {
	if !r.sampled {
		r.srtt, r.rttvar, r.sampled = d, d/2, true
		return
	}
	diff := r.srtt - d
	if diff < 0 {
		diff = -diff
	}
	r.rttvar = (3*r.rttvar + diff) / 4
	r.srtt = (7*r.srtt + d) / 8
}

// SRTT is the smoothed round trip.
func (r *RTT) SRTT() time.Duration { return r.srtt }

// SendInterval is mosh's send interval for a smoothed round trip:
// SRTT/2 rounded up to the millisecond, clamped to [SendIntervalMin,
// SendIntervalMax].
func SendInterval(srtt time.Duration) time.Duration {
	d := (srtt/2 + time.Millisecond - 1).Truncate(time.Millisecond)
	return min(max(d, SendIntervalMin), SendIntervalMax)
}
