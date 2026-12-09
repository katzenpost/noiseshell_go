// Package muxtest is the channel-layer test suite that both mux
// implementations must pass (PLAN section 3.3, "both produce the same
// channel objects and pass the same test suite"). A mux package's test
// calls Suite with a factory that builds two connected muxes; the suite
// covers opens in both directions, interleaving, stderr, half-close, close,
// request/reply, large writes, bulk round trips and the edge cases around
// abandoned opens and frames arriving after a local close.
package muxtest
