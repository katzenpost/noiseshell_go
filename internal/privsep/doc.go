// Package privsep is the server's privilege separation (PLAN section 4,
// D3). One binary, noiseshd, re-execs itself with --role for each child:
//
//	noiseshd (root; parses config; opens socket and key file; spawns; brokers)
//	  noiseshd --role key        holds the static private key; answers
//	                             DH/decapsulate requests only
//	  noiseshd --role transport  owns the UDP socket; runs QUIC and every
//	                             Noise handshake; relays ciphertext after
//	  noiseshd --role session    one per connection, uid = the user;
//	                             decrypts, runs channels, execs the shell
//
// Each role is a separate exec with SysProcAttr{Chroot, Credential, Setsid,
// Pdeathsig} and receives its endowment as file descriptors via ExtraFiles,
// never as names (the Agoric lesson). The monitor protocol between
// transport and noiseshd is typed, length bounded, fatal on violation, and
// permits each request at most once. Phase 2 runs single-process with
// --no-privsep; phase 3 adds the four-process form. Stub.
package privsep
