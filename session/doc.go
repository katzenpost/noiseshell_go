// Package session implements the session channel type (PLAN section 3.3)
// on both sides. Serve is the server: it accepts a session open, honours
// env requests from the allowlist, runs exactly one exec or shell request
// as a child process with stdin, stdout and stderr piped to the channel,
// forwards signal requests, and ends the channel with exit_status or
// exit_signal after the output has drained. Run is the client: it opens
// the channel, sends env and exec (or shell), pipes the caller's stdin,
// stdout and stderr with ssh's half-close rules (stdin EOF sends eof; the
// remote's eof ends stdout; the exit status is returned only after the
// output has been written), and returns the remote exit code.
//
// A remote command runs as "<shell> -c <command>", command being the argv
// elements joined with single spaces exactly as the client received them,
// so rsync --server and git-upload-pack invocations arrive intact. PTY
// allocation is phase 2b.
package session
