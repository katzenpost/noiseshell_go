// Package config defines the TOML files of PLAN section 6 and decodes them
// strictly with go-toml/v2, so an unknown key is an error with a line
// number. Files and their locations (~/.noisesh is $NOISESH_HOME if set):
//
//	~/.noisesh/config.toml                        Client
//	~/.noisesh/protocols/*.toml                   ProtocolFile (shared shape)
//	~/.noisesh/known_hosts.toml                   pinned host keys
//	~/.noisesh/authorized.toml                    keys allowed to log in as me
//	~/.noisesh/keys/                              identity key files
//	$XDG_RUNTIME_DIR/noisesh/                     agent and master sockets ($TMPDIR/noisesh-<uid> if unset)
//	/etc/noisesh/noiseshd.toml                    Server
//
// Protocol files are identical on both sides by construction: the
// [protocol] table has no client-only or server-only fields. Config files
// are not compatible with OpenSSH and are not meant to be.
package config
