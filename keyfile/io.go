package keyfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Save writes the PEM file at path with PrivateFileMode, creating parent
// directories with DirMode. It refuses to overwrite an existing file.
func Save(path string, f *File) error {
	b, err := Encode(f)
	if err != nil {
		return err
	}
	return writeNew(path, b, PrivateFileMode)
}

// SavePublic writes the header's public key beside path (path + PublicSuffix)
// in hpqc's PEM format with PublicFileMode and returns that path.
func SavePublic(path string, h *Header) (string, error) {
	b, err := h.PublicPEM()
	if err != nil {
		return "", err
	}
	pubPath := path + PublicSuffix
	return pubPath, writeNew(pubPath, b, PublicFileMode)
}

// Load reads and decodes the PEM file at path. Nothing is decrypted.
func Load(path string) (*File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxPEMSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPEMSize {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrFormat, path, maxPEMSize)
	}
	return Decode(b)
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), DirMode); err != nil {
		return err
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := fh.Write(b); err != nil {
		fh.Close()
		return err
	}
	return fh.Close()
}

// LoadPublic reads the public key PEM at path (at most maxPEMSize bytes)
// and returns every reading of it, as ParsePublicPEMAnyKind does.
func LoadPublic(path string) ([]*PublicKey, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxPEMSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPEMSize {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrFormat, path, maxPEMSize)
	}
	return ParsePublicPEMAnyKind(b)
}
