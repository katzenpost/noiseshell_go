// Package master is the connection master (PLAN section 5): the first
// noisesh to a (host, port, user, protocol) tuple listens on a hashed unix
// socket in $XDG_RUNTIME_DIR/noisesh/; later invocations connect, pass
// their descriptors 0, 1 and 2 with SCM_RIGHTS together with a CBOR
// request (command, env, pty), forward window size changes, and receive
// the exit status back, while the master opens one more channel on the
// connection it already holds. The semantics are OpenSSH's ControlMaster
// auto: a stale socket (nothing listening) is removed and the caller dials
// directly; the master exits once its own session and every passed-in one
// have ended (no ControlPersist in this phase, PersistDefault).
//
// Wire format on the unix socket: records "u16be length || CBOR" of
// {0: kind, 1: body}; kinds are KindRequest (client to master, exactly
// once, with the three descriptors as ancillary data on the same
// sendmsg), KindWinch (client to master, any number), KindAccepted
// (master to client, first, once the master has counted the connection;
// a client whose connection ends before it connects directly) and
// KindExit (master to client, once, ending the exchange). The master owns the passed
// descriptors for the session's duration and sets them non-blocking so a
// read can be interrupted when the session ends, as ssh does.
package master
