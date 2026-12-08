package quic

import "time"

const (
	// ALPN is the private application protocol name offered in the
	// throwaway TLS handshake.
	ALPN = "noisesh/1"
	// ExporterLabel is the TLS exporter label whose output is Binding().
	ExporterLabel = "EXPORTER-noisesh-binding"
	// ExporterLength is the number of binding bytes exported.
	ExporterLength = 32
	// RTTHint is the Caps.RTTHint reported for direct QUIC paths.
	RTTHint = time.Millisecond
)
