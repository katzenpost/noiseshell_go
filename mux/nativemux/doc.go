// Package nativemux implements mux.Mux over a transport.Multiplexed Conn
// (quic): one transport stream per channel, each with its own derived Noise
// cipher state, and stream mux.ControlStreamID for control frames. Stub
// until phase 1.
package nativemux
