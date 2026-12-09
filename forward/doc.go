// Package forward is TCP port forwarding over channels (PLAN section 3.3,
// phase 4b): RFC 4254 section 7 semantics simplified to our frames. A
// direct_tcp channel (client to server, ssh's -L and -D) asks the server
// to connect to host:port and carries the bytes; a forwarded_tcp channel
// (server to client, ssh's -R) carries a connection the server accepted on
// a listener the client asked for with the tcpip_forward global request.
// Both multiplexers carry them unchanged. On the server the forwards run
// in the session role as the user, so an outbound connect carries the
// user's authority and the server's [forwarding] table decides what is
// allowed (sshd's AllowTcpForwarding and GatewayPorts, minimal). The
// client side has Local, Dynamic (a SOCKS5 listener) and Remote. Unix
// socket forwarding (streamlocal) is not implemented.
package forward
