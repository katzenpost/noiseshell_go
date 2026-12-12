package filemode

import "strings"

// errBadName is the reply for a component the protocol forbids.
var errBadName = &Error{Code: CodeInvalidFilename, Msg: "name must be one non-empty component without '/' or NUL, not '.' or '..'"}

// validName enforces the component rule: the server never interprets a
// path string, so a name is exactly one directory entry.
func validName(name string) error {
	if name == "" || len(name) > MaxNameLen || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errBadName
	}
	return nil
}
