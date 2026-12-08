// Package sshcompat parses the ssh(1) command line subset that rsync, git,
// scp and sftp use to invoke their transport (PLAN sections 2 and 5):
//
//	-l user -p port -4 -6 -o key=value -i file -T -q -v -G
//	-W host:port -J jump -s -N -n -t -F file -E logfile
//	[user@]host [command ...]
//
// Rules copied from OpenSSH's ssh.c: options are getopt-style, clustered
// (-vvT) or with attached values (-p2222); parsing stops at the first
// non-option argument, the destination; every following argument is joined
// with single spaces into one exec string; -l wins over user@host; every
// other letter of OpenSSH's option string is accepted and ignored and
// reported through Invocation.Ignored (noisesh warns under -v). Unknown
// letters are errors. ssh:// destinations are not parsed in phase 0.
//
// -G must print the resolved configuration and exit 0 without connecting:
// git probes it to decide whether a transport is OpenSSH-compatible, and
// without it refuses -p and -4/-6.
package sshcompat
