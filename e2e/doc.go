// Package e2e holds the end-to-end tests of PLAN phase 2: the built
// noiseshd, noisesh and noisesh-keygen binaries talking over loopback on
// every MVP transport (quic, tcp, socks through an in-process SOCKS5
// server), with temporary XDG directories and generated keys; then rsync
// and git driving noisesh as their transport, skipped when those tools are
// absent. It has no non-test code.
package e2e
