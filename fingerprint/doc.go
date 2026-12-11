// Package fingerprint renders a key fingerprint (keyfile.Fingerprint,
// "BLAKE2b:<base64>") for people to compare: a phrase of words and a
// coloured identicon.
//
// The words carry the comparison. User studies of fingerprint
// representations (Tan et al., "Can Unicorns Help Users Compare Crypto Key
// Fingerprints?", CHI 2017) found word phrases the most accurate and
// fastest against an attacker's near-miss key, and pictures, OpenSSH's
// randomart included, the weakest: the picture is for spotting at a glance
// that a key changed, not for verifying one.
//
// Words: the first WordCount*11 bits of the digest index the BIP-39
// English word list (2048 words, chosen to be unambiguous by their first
// four letters). Six words carry 66 bits.
//
// Identicon: an ArtSize x ArtSize grid mirrored left to right, as GitHub's
// identicons are, each cell empty or one of three colours derived from the
// digest; without colour, three shades of block.
//
// wordlist.txt is the BIP-39 English list (bitcoin/bips, bip-0039/english.txt,
// 2-clause BSD), SHA-256 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda.
package fingerprint
