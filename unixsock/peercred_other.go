//go:build !linux && !darwin && !freebsd

package unixsock

import "errors"

// peerCred is unimplemented here, so every peer check fails closed.
func peerCred(int) (Cred, error) {
	return Cred{}, errors.New("unixsock: peer credentials are not implemented on this system")
}
