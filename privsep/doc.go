// Package privsep is the server's privilege separation (PLAN section 4,
// D3). The server is four roles:
//
//	Broker     (noiseshd itself: parses config, opens sockets and the key
//	            file, decides authorization, spawns the others)
//	Key        holds the static private key; answers DH/decapsulate only
//	Transport  owns the listening socket; runs the transport and every
//	           Noise handshake; relays ciphertext afterwards
//	Session    one per connection, uid = the user; decrypts, runs channels,
//	           execs the shell
//
// Phase 2 runs all four in one process (noiseshd --no-privsep): the roles
// are separate Go types with the interfaces the processes will speak
// across, so phase 3 can re-exec noiseshd --role key|transport|session for
// each with SysProcAttr{Chroot, Credential, Setsid, Pdeathsig} and an
// endowment of file descriptors, and nothing above this package changes.
// The seams are: Key is reached through agent.Backend (the same interface
// noisesh-agent will implement); Transport asks the Broker through
// conn.Authorizer, which becomes the typed, once-only monitor protocol;
// Session receives a conn.Server, which becomes cipher states plus a
// socketpair.
//
// Sessions run as the server's own user in this phase; a hello for any
// other account is refused.
package privsep
