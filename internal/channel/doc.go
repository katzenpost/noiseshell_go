// Package channel is the noisesh equivalent of SSH channels (PLAN section
// 3.3): channel open and close, requests and replies, half-close in each
// direction, exit status propagation and stderr as extended data, built on
// mux.Mux. Channel types in v1 are session, file (PLAN section 3.4),
// direct_tcp and forwarded_tcp; there is no agent channel type and never
// will be (D4). Channels are concrete types, not an interface: they are the
// protocol. Stub until phase 1.
package channel
