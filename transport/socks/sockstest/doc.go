// Package sockstest is a minimal SOCKS5 server (RFC 1928: no
// authentication, CONNECT, IPv4, IPv6 and domain-name destinations) for
// tests of the socks transport and the end-to-end suite. It records the
// destinations it was asked for so a test can assert that an onion-style
// host name reached the proxy unresolved. It is not for production use.
package sockstest
