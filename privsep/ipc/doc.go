// Package ipc is the typed, length-bounded message protocol between the
// server's role processes (PLAN section 4, research/01 section 1.3): sshd's
// monitor protocol, kept where it is good and tightened where it is not.
//
// Framing on a socketpair: u32be length || u8 type || CBOR body, where the
// length counts the type byte and the body and may not exceed MaxMessage.
// A message may carry one file descriptor as SCM_RIGHTS ancillary data on
// the same sendmsg. Bodies are strict CBOR (deterministic on output, no
// indefinite lengths, no tags, unknown keys rejected).
//
// Requests are answered by exactly one reply whose type the requester
// names (Expect); any other type is a protocol violation and ends the
// connection. The serving side runs a Table: every request type has
// Permit and Once flags, a request whose type is unknown or not permitted
// is fatal (ErrViolation, connection closed, the caller exits or kills
// the peer), and a Once type loses its permit after one dispatch. A
// handler may Permit further types, which is how a role's state machine
// advances (sshd's MON_PERMIT and MON_ONCE). Logging never travels on this
// channel: each child has its own log descriptor.
package ipc
