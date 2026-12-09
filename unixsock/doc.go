// Package unixsock owns a unix socket for the life of a listening process
// and checks who is at the other end of a connection. The master
// (noisesh's connection master) and noisesh-agent share it.
//
// Ownership is an exclusive flock on a lock file beside the socket
// (path+LockSuffix), held for as long as the listener lives. A socket file
// found while holding the lock is not another live owner's, so it is
// unlinked, but only after a connect to it fails and only if it is a
// socket: something answering there is left alone. This closes the window
// between "nothing answers" and "remove and bind" in which a second
// starter could unlink a socket the first one just bound.
package unixsock
