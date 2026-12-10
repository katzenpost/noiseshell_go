package master

import (
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
)

const (
	// SocketPrefix prefixes the socket file name; the rest is the tuple hash.
	SocketPrefix = agent.MasterSocketPrefix
	// HashLabel domain-separates the socket name hash.
	HashLabel = "noisesh-master-v2"
	// HashSize is the socket name hash length in bytes (hex in the name).
	HashSize = 16

	// OptionControlMaster is the -o key; ValueAuto (default) and ValueYes
	// enable sharing, ValueNo disables it.
	OptionControlMaster = "ControlMaster"
	ValueAuto           = "auto"
	ValueYes            = "yes"
	ValueNo             = "no"
	// PersistDefault is the ControlPersist policy: the master exits when
	// its last session ends. There is no config knob in this phase.
	PersistDefault = false

	// Message kinds on the socket.
	KindRequest uint8 = 1
	KindWinch   uint8 = 2
	KindExit    uint8 = 3
	// KindFile asks the master for a file channel: no descriptors travel
	// with it, and from the master's acknowledgement on the socket carries
	// the file protocol (filemode) bytes in both directions.
	KindFile uint8 = 4
	// KindAccepted: master to client, first, once the master has counted
	// the connection and so will run its request to the end. A client
	// whose connection ends before it was refused by a master on its way
	// out, and connects directly.
	KindAccepted uint8 = 5

	// MaxMessage bounds one record.
	MaxMessage = 64 * 1024
	// oobSize is room for the SCM_RIGHTS control message of three fds.
	oobSize = 64
	// PassedFDs is how many descriptors a request carries: 0, 1, 2.
	PassedFDs = 3

	// ConnectTimeout bounds a thin client's connect to a master.
	ConnectTimeout = 2 * time.Second
	// SocketMode is the unix socket's permission bits.
	SocketMode = 0o600
)
