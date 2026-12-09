// Package conn is the connection layer between the transports and the
// channel layer (PLAN sections 3.2, 4 step 1 and 6): Dial runs the Noise
// handshake as the initiator over a transport, sends the requested user in
// the first encrypted payload (noise.Hello), verifies the server's static
// key against known_hosts with OpenSSH's StrictHostKeyChecking semantics,
// and returns a Client whose Mux is nativemux when the transport has
// native streams and inbandmux otherwise. Accept is the server side: it
// runs the responder handshake, reads the hello, asks an Authorizer whether
// the client's static key may log in as that user, and returns a Server
// with the matching Mux.
//
// KnownHosts and Authorizer are interfaces because the plan names a second
// implementation for both stores (PLAN section 7a: TOML files now,
// something else later); FileKnownHosts and FileAuthorizer are the TOML
// ones.
package conn
