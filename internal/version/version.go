// Package version holds the build version string shared by the four
// binaries. The Makefile sets it with -ldflags "-X .../version.Version=...";
// a plain "go build" leaves the development default.
package version

// Version is the human-readable version of this build.
var Version = "0.0.0-dev"
