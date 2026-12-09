package master

import (
	"encoding/hex"
	"path/filepath"

	"golang.org/x/crypto/blake2b"
)

// SocketPath names the master socket for a tuple: runtimeDir is
// $XDG_RUNTIME_DIR/noisesh, address the dialed host:port, user the remote
// account and proto the canonical protocol string.
func SocketPath(runtimeDir, address, user, proto string) string {
	h, err := blake2b.New(HashSize, nil)
	if err != nil {
		panic(err)
	}
	for _, part := range []string{HashLabel, address, user, proto} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return filepath.Join(runtimeDir, SocketPrefix+hex.EncodeToString(h.Sum(nil)))
}
