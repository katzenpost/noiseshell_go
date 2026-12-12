package main

import "testing"

// A host line arrives by copy and paste or over a channel the user does
// not control: parsing must never panic.
func FuzzParseHostLine(f *testing.F) {
	f.Add("noisesh://203.0.113.7:41234/#key=AAAA&proto=Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b")
	f.Add("noisesh://[2001:db8::1]:7447/#key=%2F%2F")
	f.Fuzz(func(t *testing.T, s string) {
		ParseHostLine(s, "pq")
	})
}
