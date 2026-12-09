// Package chanfsm is the lifecycle of one multiplexed channel as a pure
// state machine: open, open_ok and open_err, half-close in each direction
// (eof, eor), close, and the bookkeeping of requests and replies.
//
// It does no I/O, starts no goroutines and takes no locks. A mux feeds it
// normalized events (a frame arrived, the application called Close, the
// transport stream ended) through State.Step and gets back the next state
// and an ordered list of effects (send this frame, half-close the stream,
// release the channel, wake readers, report a protocol violation), which
// the mux's adapter executes. Both nativemux and inbandmux drive their
// channels through it, so the two implementations agree on what is legal
// in each state and on the order of what goes out.
//
// The package is a Go implementation detail, not a cross-language
// specification: the observable frame sequences other implementations
// must match are the interop vectors under testdata.
package chanfsm
