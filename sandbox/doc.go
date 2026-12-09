// Package sandbox applies the in-process least-authority mechanism of the
// host platform after a role has finished its setup (PLAN section 4):
// Capsicum on FreeBSD and HardenedBSD (cap_enter, rights limited per
// descriptor), pledge on OpenBSD, Landlock plus no_new_privs plus rlimits on
// Linux, and seccomp only with a per-Go-version allowlist. Outer containment
// (jail, chroot) is the operator's and composes with this. Rlimits are set
// after the Go runtime raises RLIMIT_NOFILE at init. Each platform is a
// separate implementation behind one interface, which is why an interface
// is allowed here (PLAN section 7a). Stub until phase 3.
package sandbox
