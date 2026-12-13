//go:build pigeonhole

// Package thintest is an in-process fake kpclientd, the Katzenpost client
// daemon, for tests of the pigeonhole transport. It speaks the protocol of
// katzenpost's client/thin, using that package's own message types:
// framing, the handshake and the box and voucher requests (not requests to
// mixnet services, so no voucher router or service directory).
// It keeps boxes in memory, addressed by their real BACAP box IDs, so two
// clients of one Daemon see each other's writes as they would through the
// mixnet. Envelopes are fakes: the descriptor the daemon returns is a CBOR
// note of the box and plaintext it stands for, and no BACAP encryption
// happens. It is not for production use.
package thintest

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/katzenpost/hpqc/bacap"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/katzenpost/client/thin"
	sgeo "github.com/katzenpost/katzenpost/core/sphinx/geo"
	"github.com/katzenpost/katzenpost/pigeonhole"
	pgeo "github.com/katzenpost/katzenpost/pigeonhole/geo"
)

// Defaults of a Daemon.
const (
	// DefaultMaxPlaintext is the box plaintext size the daemon announces,
	// the thin_client vectors' value.
	DefaultMaxPlaintext = 1553
	// DefaultUserForwardPayloadLength is the Sphinx payload it announces.
	DefaultUserForwardPayloadLength = 2000
	// SocketName is the socket file Listen creates in its directory.
	SocketName = "kpclientd.sock"
	// readRetries and readRetryInterval bound a read of an unwritten box
	// without NoRetryOnBoxIDNotFound, as the real daemon's retries do.
	readRetries       = 10
	readRetryInterval = 20 * time.Millisecond
	// copyChunk is the payload per copy-stream envelope.
	copyChunk = 1024
)

// fakeEnvelope is what the Daemon hands out as an envelope descriptor: the
// operation it stands for.
type fakeEnvelope struct {
	Write     bool   `cbor:"0,keyasint"`
	BoxID     []byte `cbor:"1,keyasint"`
	Plaintext []byte `cbor:"2,keyasint"`
}

type stored struct {
	plaintext []byte
	tombstone bool
}

// Daemon is one fake kpclientd. Fields are read at Listen or Serve time
// and may be set before.
type Daemon struct {
	// Geometry is announced in the handshake.
	Geometry pgeo.Geometry
	// Sphinx is announced in the handshake.
	Sphinx sgeo.Geometry
	// Offline announces the daemon as not connected to the mixnet.
	Offline bool
	// PKIDocument is sent in the handshake; empty means none yet.
	PKIDocument []byte
	// Latency delays every mixnet operation (resends and copy commands)
	// by between half and one and a half times its value.
	Latency time.Duration
	// NoGeometry omits the geometries, as an older daemon would.
	NoGeometry bool
	// InstanceToken is the daemon's own.
	InstanceToken [sessionTokenLength]byte

	mu       sync.Mutex
	boxes    map[[32]byte]stored
	sessions map[[sessionTokenLength]byte][]byte
	resends  map[[32]byte]chan struct{} // in flight, cancellable
	requests []*thin.Request
	conns    map[*conn]struct{}
	writes   int

	l    net.Listener
	wg   sync.WaitGroup
	once sync.Once
}

type conn struct {
	d  *Daemon
	c  net.Conn
	mu sync.Mutex // one writer
}

// Listen starts a Daemon on a unix socket in dir and returns it; Addr is
// the socket path.
func (d *Daemon) Listen(dir string) error {
	d.init()
	path := filepath.Join(dir, SocketName)
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	d.l = l
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				d.Serve(c)
			}()
		}
	}()
	return nil
}

// Addr is the socket path Listen created.
func (d *Daemon) Addr() string {
	if d.l == nil {
		return ""
	}
	return d.l.Addr().String()
}

// Close stops listening and drops every connection.
func (d *Daemon) Close() {
	if d.l != nil {
		d.l.Close()
	}
	d.Disconnect()
	d.wg.Wait()
}

// Disconnect drops every client connection without a ShutdownEvent.
func (d *Daemon) Disconnect() {
	d.mu.Lock()
	for c := range d.conns {
		c.c.Close()
	}
	d.mu.Unlock()
}

// Shutdown sends every client a ShutdownEvent and drops it.
func (d *Daemon) Shutdown() {
	d.Broadcast(&thin.Response{ShutdownEvent: &thin.ShutdownEvent{}})
	d.Disconnect()
}

// Broadcast sends an unsolicited response to every client.
func (d *Daemon) Broadcast(r *thin.Response) {
	d.mu.Lock()
	conns := make([]*conn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		c.send(r)
	}
}

// SetConnected announces a change of the daemon's mixnet connection.
func (d *Daemon) SetConnected(connected bool) {
	d.mu.Lock()
	d.Offline = !connected
	d.mu.Unlock()
	d.Broadcast(&thin.Response{ConnectionStatusEvent: &thin.ConnectionStatusEvent{IsConnected: connected, InstanceToken: d.InstanceToken}})
}

// Requests returns every request received so far, SessionToken included.
func (d *Daemon) Requests() []*thin.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*thin.Request(nil), d.requests...)
}

// Writes counts box writes, tombstones included.
func (d *Daemon) Writes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.writes
}

// Box reports what is stored at a box: its plaintext, whether it is a
// tombstone, and whether anything is stored at all.
func (d *Daemon) Box(readCap *bacap.ReadCap, idx *bacap.MessageBoxIndex) ([]byte, bool, bool) {
	id, err := readCap.DeriveBoxID(idx)
	if err != nil {
		return nil, false, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.boxes[key(id.Bytes())]
	return s.plaintext, s.tombstone, ok
}

func (d *Daemon) init() {
	d.once.Do(func() {
		d.boxes = make(map[[32]byte]stored)
		d.sessions = make(map[[sessionTokenLength]byte][]byte)
		d.resends = make(map[[32]byte]chan struct{})
		d.conns = make(map[*conn]struct{})
		if d.Geometry.MaxPlaintextPayloadLength == 0 {
			d.Geometry = pgeo.Geometry{MaxPlaintextPayloadLength: DefaultMaxPlaintext, NIKEName: "x25519", SignatureSchemeName: "Ed25519"}
		}
		if d.Sphinx.UserForwardPayloadLength == 0 {
			d.Sphinx = sgeo.Geometry{UserForwardPayloadLength: DefaultUserForwardPayloadLength, NIKEName: "x25519"}
		}
		if d.InstanceToken == ([sessionTokenLength]byte{}) {
			rand.Read(d.InstanceToken[:])
		}
	})
}

// Serve speaks the protocol on one connection (a net.Pipe end in tests)
// until it ends.
func (d *Daemon) Serve(nc net.Conn) {
	d.init()
	c := &conn{d: d, c: nc}
	d.mu.Lock()
	d.conns[c] = struct{}{}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.conns, c)
		d.mu.Unlock()
		nc.Close()
	}()
	status := &thin.ConnectionStatusEvent{IsConnected: !d.Offline, InstanceToken: d.InstanceToken}
	if !d.NoGeometry {
		geo, sphinx := d.Geometry, d.Sphinx
		status.PigeonholeGeometry, status.SphinxGeometry = &geo, &sphinx
	}
	if err := c.send(&thin.Response{ConnectionStatusEvent: status}); err != nil {
		return
	}
	if err := c.send(&thin.Response{NewPKIDocumentEvent: &thin.NewPKIDocumentEvent{Payload: d.PKIDocument}}); err != nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		var req thin.Request
		if err := readFrame(nc, &req); err != nil {
			return
		}
		d.mu.Lock()
		d.requests = append(d.requests, &req)
		d.mu.Unlock()
		if req.ThinClose != nil {
			return
		}
		// Each request is served on its own, as the daemon does: a resend
		// blocks for a mixnet round trip while others proceed.
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := d.handle(&req); r != nil {
				c.send(r)
			}
		}()
	}
}

func (c *conn) send(r *thin.Response) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeFrame(c.c, r)
}

// delay waits out one mixnet round trip.
func (d *Daemon) delay() {
	if d.Latency <= 0 {
		return
	}
	time.Sleep(d.Latency/2 + time.Duration(mrand.Int64N(int64(d.Latency)+1)))
}

// handle answers one request.
func (d *Daemon) handle(req *thin.Request) *thin.Response {
	switch {
	case req.SessionToken != nil:
		d.mu.Lock()
		app, resumed := d.sessions[req.SessionToken.ClientInstanceToken]
		if !resumed {
			app = make([]byte, sessionTokenLength)
			rand.Read(app)
			d.sessions[req.SessionToken.ClientInstanceToken] = app
		}
		d.mu.Unlock()
		return &thin.Response{SessionTokenReply: &thin.SessionTokenReply{AppID: app, Resumed: resumed}}
	case req.NewKeypair != nil:
		return &thin.Response{NewKeypairReply: d.newKeypair(req.NewKeypair)}
	case req.EncryptRead != nil:
		return &thin.Response{EncryptReadReply: d.encryptRead(req.EncryptRead)}
	case req.EncryptWrite != nil:
		return &thin.Response{EncryptWriteReply: d.encryptWrite(req.EncryptWrite)}
	case req.StartResendingEncryptedMessage != nil:
		return &thin.Response{StartResendingEncryptedMessageReply: d.resend(req.StartResendingEncryptedMessage)}
	case req.CancelResendingEncryptedMessage != nil:
		return &thin.Response{CancelResendingEncryptedMessageReply: &thin.CancelResendingEncryptedMessageReply{
			QueryID: req.CancelResendingEncryptedMessage.QueryID, ErrorCode: d.cancel(req.CancelResendingEncryptedMessage.EnvelopeHash)}}
	case req.StartResendingCopyCommand != nil:
		return &thin.Response{StartResendingCopyCommandReply: d.copyCommand(req.StartResendingCopyCommand)}
	case req.CancelResendingCopyCommand != nil:
		return &thin.Response{CancelResendingCopyCommandReply: &thin.CancelResendingCopyCommandReply{
			QueryID: req.CancelResendingCopyCommand.QueryID, ErrorCode: d.cancel(req.CancelResendingCopyCommand.WriteCapHash)}}
	case req.NextMessageBoxIndex != nil:
		r := &thin.NextMessageBoxIndexReply{QueryID: req.NextMessageBoxIndex.QueryID}
		if req.NextMessageBoxIndex.MessageBoxIndex == nil {
			r.ErrorCode = thin.ThinClientErrorInvalidRequest
			return &thin.Response{NextMessageBoxIndexReply: r}
		}
		next, err := req.NextMessageBoxIndex.MessageBoxIndex.NextIndex()
		if err != nil {
			r.ErrorCode = thin.ThinClientErrorInternalError
		}
		r.NextMessageBoxIndex = next
		return &thin.Response{NextMessageBoxIndexReply: r}
	case req.CreateCourierEnvelopesFromPayload != nil:
		return &thin.Response{CreateCourierEnvelopesFromPayloadReply: d.createEnvelopes(req.CreateCourierEnvelopesFromPayload)}
	case req.VoucherMint != nil:
		return &thin.Response{VoucherMintReply: voucherMint(req.VoucherMint)}
	case req.VoucherInduct != nil:
		return &thin.Response{VoucherInductReply: voucherInduct(req.VoucherInduct)}
	case req.VoucherOpen != nil:
		return &thin.Response{VoucherOpenReply: voucherOpen(req.VoucherOpen)}
	case req.VoucherDeriveStream != nil:
		return &thin.Response{VoucherDeriveStreamReply: voucherDeriveStream(req.VoucherDeriveStream)}
	}
	return nil
}

func (d *Daemon) newKeypair(q *thin.NewKeypair) *thin.NewKeypairReply {
	r := &thin.NewKeypairReply{QueryID: q.QueryID}
	if len(q.Seed) != seedLength {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	var seed [seedLength]byte
	copy(seed[:], q.Seed)
	wc, err := bacap.NewWriteCap(mrand.NewChaCha8(seed))
	if err != nil {
		r.ErrorCode = thin.ThinClientImpossibleNewWriteCapError
		return r
	}
	r.WriteCap, r.ReadCap, r.FirstMessageIndex = wc, wc.ReadCap(), wc.GetMessageBoxIndex()
	return r
}

func (d *Daemon) encryptRead(q *thin.EncryptRead) *thin.EncryptReadReply {
	r := &thin.EncryptReadReply{QueryID: q.QueryID}
	if q.ReadCap == nil || q.MessageBoxIndex == nil {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	id, err := q.ReadCap.DeriveBoxID(q.MessageBoxIndex)
	if err != nil {
		r.ErrorCode = thin.ThinClientErrorInvalidReadCapability
		return r
	}
	r.MessageCiphertext, r.EnvelopeDescriptor, r.EnvelopeHash = d.envelope(fakeEnvelope{BoxID: id.Bytes()})
	if r.NextMessageBoxIndex, err = q.MessageBoxIndex.NextIndex(); err != nil {
		r.ErrorCode = thin.ThinClientErrorInternalError
	}
	return r
}

func (d *Daemon) encryptWrite(q *thin.EncryptWrite) *thin.EncryptWriteReply {
	r := &thin.EncryptWriteReply{QueryID: q.QueryID}
	if q.WriteCap == nil || q.MessageBoxIndex == nil {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	if len(q.Plaintext) > d.Geometry.MaxPlaintextPayloadLength {
		r.ErrorCode = thin.ThinClientErrorPayloadTooLarge
		return r
	}
	id, err := q.WriteCap.DeriveBoxID(q.MessageBoxIndex)
	if err != nil {
		r.ErrorCode = thin.ThinClientErrorInvalidWriteCapability
		return r
	}
	r.MessageCiphertext, r.EnvelopeDescriptor, r.EnvelopeHash = d.envelope(fakeEnvelope{Write: true, BoxID: id.Bytes(), Plaintext: bytes.Clone(q.Plaintext)})
	if r.NextMessageBoxIndex, err = q.MessageBoxIndex.NextIndex(); err != nil {
		r.ErrorCode = thin.ThinClientErrorInternalError
	}
	return r
}

// envelope encodes a fake envelope: the descriptor carries the operation,
// the ciphertext is a random stand-in, the hash is of the descriptor.
func (d *Daemon) envelope(e fakeEnvelope) (ct, desc []byte, hash *[32]byte) {
	desc, err := cbor.Marshal(&e)
	if err != nil {
		panic(err)
	}
	ct = make([]byte, 32)
	rand.Read(ct)
	h := blake2b.Sum256(desc)
	return ct, desc, &h
}

// resend performs the envelope's operation after a round trip, unless it is
// cancelled first.
func (d *Daemon) resend(q *thin.StartResendingEncryptedMessage) *thin.StartResendingEncryptedMessageReply {
	r := &thin.StartResendingEncryptedMessageReply{QueryID: q.QueryID}
	var e fakeEnvelope
	if q.EnvelopeHash == nil || cbor.Unmarshal(q.EnvelopeDescriptor, &e) != nil || len(e.BoxID) != 32 || (q.ReadCap == nil) == (q.WriteCap == nil) {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	cancelled := d.track(*q.EnvelopeHash)
	defer d.untrack(*q.EnvelopeHash)
	k := key(e.BoxID)
	tries := 1
	if !e.Write && !q.NoRetryOnBoxIDNotFound {
		tries = readRetries
	}
	for try := 0; try < tries; try++ {
		if try > 0 {
			time.Sleep(readRetryInterval)
		}
		d.delay()
		select {
		case <-cancelled:
			r.ErrorCode = thin.ThinClientErrorStartResendingCancelled
			return r
		default:
		}
		d.mu.Lock()
		s, ok := d.boxes[k]
		switch {
		case e.Write:
			d.writes++
			// As on the replicas (and katzenpost's phtest): the first data
			// write of a box wins, and a tombstone replaces whatever is there.
			if ok && len(e.Plaintext) > 0 {
				if q.NoIdempotentBoxAlreadyExists {
					r.ErrorCode = pigeonhole.ReplicaErrorBoxAlreadyExists
				}
			} else {
				d.boxes[k] = stored{plaintext: e.Plaintext, tombstone: len(e.Plaintext) == 0}
			}
			d.mu.Unlock()
			return r
		case !ok:
			d.mu.Unlock()
			r.ErrorCode = pigeonhole.ReplicaErrorBoxIDNotFound
			continue
		case s.tombstone:
			d.mu.Unlock()
			r.ErrorCode = pigeonhole.ReplicaErrorTombstone
			return r
		}
		d.mu.Unlock()
		r.ErrorCode = thin.ThinClientSuccess
		r.Plaintext = bytes.Clone(s.plaintext)
		return r
	}
	return r
}

// track registers an in-flight operation; the channel closes on cancel.
func (d *Daemon) track(h [32]byte) <-chan struct{} {
	ch := make(chan struct{})
	d.mu.Lock()
	d.resends[h] = ch
	d.mu.Unlock()
	return ch
}

func (d *Daemon) untrack(h [32]byte) {
	d.mu.Lock()
	delete(d.resends, h)
	d.mu.Unlock()
}

// cancel ends the in-flight operation with this hash; one that is not in
// flight is not an error, as upstream.
func (d *Daemon) cancel(h *[32]byte) uint8 {
	if h == nil {
		return thin.ThinClientErrorInvalidRequest
	}
	d.mu.Lock()
	ch, ok := d.resends[*h]
	if ok {
		delete(d.resends, *h)
		close(ch)
	}
	d.mu.Unlock()
	return thin.ThinClientSuccess
}

// createEnvelopes chunks the payload into fake copy-stream envelopes, each
// a write of one destination box.
func (d *Daemon) createEnvelopes(q *thin.CreateCourierEnvelopesFromPayload) *thin.CreateCourierEnvelopesFromPayloadReply {
	r := &thin.CreateCourierEnvelopesFromPayloadReply{QueryID: q.QueryID}
	if q.DestWriteCap == nil || q.DestStartIndex == nil {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	idx := q.DestStartIndex
	payload := q.Payload
	for len(payload) > 0 {
		chunk := payload[:min(len(payload), copyChunk)]
		payload = payload[len(chunk):]
		id, err := q.DestWriteCap.DeriveBoxID(idx)
		if err != nil {
			r.ErrorCode = thin.ThinClientErrorInvalidWriteCapability
			return r
		}
		_, desc, _ := d.envelope(fakeEnvelope{Write: true, BoxID: id.Bytes(), Plaintext: bytes.Clone(chunk)})
		r.Envelopes = append(r.Envelopes, desc)
		if idx, err = idx.NextIndex(); err != nil {
			r.ErrorCode = thin.ThinClientErrorInternalError
			return r
		}
	}
	r.NextDestIndex = idx
	return r
}

// copyCommand replays the envelopes stored in the temporary stream, from
// its capability's own index on, into their destination boxes.
func (d *Daemon) copyCommand(q *thin.StartResendingCopyCommand) *thin.StartResendingCopyCommandReply {
	r := &thin.StartResendingCopyCommandReply{QueryID: q.QueryID}
	if q.WriteCap == nil {
		r.ErrorCode = thin.ThinClientErrorInvalidRequest
		return r
	}
	wcb, err := q.WriteCap.MarshalBinary()
	if err != nil {
		r.ErrorCode = thin.ThinClientErrorInvalidWriteCapability
		return r
	}
	h := blake2b.Sum256(wcb)
	cancelled := d.track(h)
	defer d.untrack(h)
	d.delay()
	select {
	case <-cancelled:
		r.ErrorCode = thin.ThinClientErrorStartResendingCancelled
		return r
	default:
	}
	idx := q.WriteCap.GetMessageBoxIndex()
	n := 0
	for {
		id, err := q.WriteCap.DeriveBoxID(idx)
		if err != nil {
			break
		}
		d.mu.Lock()
		s, ok := d.boxes[key(id.Bytes())]
		d.mu.Unlock()
		if !ok || s.tombstone {
			break
		}
		var e fakeEnvelope
		if cbor.Unmarshal(s.plaintext, &e) != nil || !e.Write || len(e.BoxID) != 32 {
			r.ErrorCode = thin.ThinClientErrorCopyCommandFailed
			r.ReplicaErrorCode = pigeonhole.ReplicaErrorInvalidPayload
			r.FailedEnvelopeIndex = uint64(n + 1)
			return r
		}
		d.mu.Lock()
		d.writes++
		if cur, ok := d.boxes[key(e.BoxID)]; !ok || cur.tombstone {
			d.boxes[key(e.BoxID)] = stored{plaintext: e.Plaintext, tombstone: len(e.Plaintext) == 0}
		}
		d.mu.Unlock()
		n++
		if idx, err = idx.NextIndex(); err != nil {
			break
		}
	}
	if n == 0 {
		r.ErrorCode = thin.ThinClientErrorCopyCommandFailed
	}
	return r
}

func key(b []byte) [32]byte {
	var k [32]byte
	copy(k[:], b)
	return k
}
