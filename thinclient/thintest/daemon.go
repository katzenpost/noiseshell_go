//go:build pigeonhole

// Package thintest is an in-process fake kpclientd for tests of the
// thinclient package and the pigeonhole transport. It speaks the daemon's
// framing and handshake, answers the Pigeonhole requests thinclient
// implements, and keeps boxes in memory, addressed by their real BACAP box
// IDs, so two clients of one Daemon see each other's writes as they would
// through the mixnet. Envelopes are fakes: the "ciphertext" the daemon
// returns is a CBOR note of the box and plaintext it stands for, and no
// BACAP encryption happens. It is not for production use.
package thintest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/noiseshell_go/thinclient"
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
	Geometry thinclient.PigeonholeGeometry
	// Sphinx is announced in the handshake.
	Sphinx thinclient.SphinxGeometry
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
	InstanceToken [thinclient.SessionTokenLength]byte

	mu       sync.Mutex
	boxes    map[[32]byte]stored
	sessions map[[thinclient.SessionTokenLength]byte][]byte
	resends  map[[32]byte]chan struct{} // in flight, cancellable
	requests []*thinclient.Request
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
	d.Broadcast(&thinclient.Response{ShutdownEvent: &thinclient.ShutdownEvent{}})
	d.Disconnect()
}

// Broadcast sends an unsolicited response to every client.
func (d *Daemon) Broadcast(r *thinclient.Response) {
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
	d.Broadcast(&thinclient.Response{ConnectionStatusEvent: &thinclient.ConnectionStatusEvent{IsConnected: connected, InstanceToken: d.InstanceToken}})
}

// Requests returns every request received so far, SessionToken included.
func (d *Daemon) Requests() []*thinclient.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*thinclient.Request(nil), d.requests...)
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
		d.sessions = make(map[[thinclient.SessionTokenLength]byte][]byte)
		d.resends = make(map[[32]byte]chan struct{})
		d.conns = make(map[*conn]struct{})
		if d.Geometry.MaxPlaintextPayloadLength == 0 {
			d.Geometry = thinclient.PigeonholeGeometry{MaxPlaintextPayloadLength: DefaultMaxPlaintext, NIKEName: "x25519", SignatureSchemeName: "Ed25519"}
		}
		if d.Sphinx.UserForwardPayloadLength == 0 {
			d.Sphinx = thinclient.SphinxGeometry{UserForwardPayloadLength: DefaultUserForwardPayloadLength, NIKEName: "x25519"}
		}
		if d.InstanceToken == ([thinclient.SessionTokenLength]byte{}) {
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
	status := &thinclient.ConnectionStatusEvent{IsConnected: !d.Offline, InstanceToken: d.InstanceToken}
	if !d.NoGeometry {
		geo, sphinx := d.Geometry, d.Sphinx
		status.PigeonholeGeometry, status.SphinxGeometry = &geo, &sphinx
	}
	if err := c.send(&thinclient.Response{ConnectionStatusEvent: status}); err != nil {
		return
	}
	if err := c.send(&thinclient.Response{NewPKIDocumentEvent: &thinclient.NewPKIDocumentEvent{Payload: d.PKIDocument}}); err != nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		var req thinclient.Request
		if err := thinclient.ReadFrame(nc, &req); err != nil {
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

func (c *conn) send(r *thinclient.Response) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return thinclient.WriteFrame(c.c, r)
}

// delay waits out one mixnet round trip.
func (d *Daemon) delay() {
	if d.Latency <= 0 {
		return
	}
	time.Sleep(d.Latency/2 + time.Duration(mrand.Int64N(int64(d.Latency)+1)))
}

// handle answers one request.
func (d *Daemon) handle(req *thinclient.Request) *thinclient.Response {
	switch {
	case req.SessionToken != nil:
		d.mu.Lock()
		app, resumed := d.sessions[req.SessionToken.ClientInstanceToken]
		if !resumed {
			app = make([]byte, thinclient.SessionTokenLength)
			rand.Read(app)
			d.sessions[req.SessionToken.ClientInstanceToken] = app
		}
		d.mu.Unlock()
		return &thinclient.Response{SessionTokenReply: &thinclient.SessionTokenReply{AppID: app, Resumed: resumed}}
	case req.NewKeypair != nil:
		return &thinclient.Response{NewKeypairReply: d.newKeypair(req.NewKeypair)}
	case req.EncryptRead != nil:
		return &thinclient.Response{EncryptReadReply: d.encryptRead(req.EncryptRead)}
	case req.EncryptWrite != nil:
		return &thinclient.Response{EncryptWriteReply: d.encryptWrite(req.EncryptWrite)}
	case req.StartResendingEncryptedMessage != nil:
		return &thinclient.Response{StartResendingEncryptedMessageReply: d.resend(req.StartResendingEncryptedMessage)}
	case req.CancelResendingEncryptedMessage != nil:
		return &thinclient.Response{CancelResendingEncryptedMessageReply: &thinclient.CancelResendingEncryptedMessageReply{
			QueryID: req.CancelResendingEncryptedMessage.QueryID, ErrorCode: d.cancel(req.CancelResendingEncryptedMessage.EnvelopeHash)}}
	case req.StartResendingCopyCommand != nil:
		return &thinclient.Response{StartResendingCopyCommandReply: d.copyCommand(req.StartResendingCopyCommand)}
	case req.CancelResendingCopyCommand != nil:
		return &thinclient.Response{CancelResendingCopyCommandReply: &thinclient.CancelResendingCopyCommandReply{
			QueryID: req.CancelResendingCopyCommand.QueryID, ErrorCode: d.cancel(req.CancelResendingCopyCommand.WriteCapHash)}}
	case req.NextMessageBoxIndex != nil:
		r := &thinclient.NextMessageBoxIndexReply{QueryID: req.NextMessageBoxIndex.QueryID}
		if req.NextMessageBoxIndex.MessageBoxIndex == nil {
			r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
			return &thinclient.Response{NextMessageBoxIndexReply: r}
		}
		next, err := req.NextMessageBoxIndex.MessageBoxIndex.NextIndex()
		if err != nil {
			r.ErrorCode = thinclient.ThinClientErrorInternalError
		}
		r.NextMessageBoxIndex = next
		return &thinclient.Response{NextMessageBoxIndexReply: r}
	case req.CreateCourierEnvelopesFromPayload != nil:
		return &thinclient.Response{CreateCourierEnvelopesFromPayloadReply: d.createEnvelopes(req.CreateCourierEnvelopesFromPayload)}
	case req.VoucherMint != nil:
		return &thinclient.Response{VoucherMintReply: voucherMint(req.VoucherMint)}
	case req.VoucherInduct != nil:
		return &thinclient.Response{VoucherInductReply: voucherInduct(req.VoucherInduct)}
	case req.VoucherOpen != nil:
		return &thinclient.Response{VoucherOpenReply: voucherOpen(req.VoucherOpen)}
	case req.VoucherDeriveStream != nil:
		return &thinclient.Response{VoucherDeriveStreamReply: voucherDeriveStream(req.VoucherDeriveStream)}
	}
	return nil
}

func (d *Daemon) newKeypair(q *thinclient.NewKeypair) *thinclient.NewKeypairReply {
	r := &thinclient.NewKeypairReply{QueryID: q.QueryID}
	if len(q.Seed) != thinclient.SeedLength {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
		return r
	}
	var seed [thinclient.SeedLength]byte
	copy(seed[:], q.Seed)
	wc, err := bacap.NewWriteCap(mrand.NewChaCha8(seed))
	if err != nil {
		r.ErrorCode = thinclient.ThinClientImpossibleNewWriteCapError
		return r
	}
	r.WriteCap, r.ReadCap, r.FirstMessageIndex = wc, wc.ReadCap(), wc.GetMessageBoxIndex()
	return r
}

func (d *Daemon) encryptRead(q *thinclient.EncryptRead) *thinclient.EncryptReadReply {
	r := &thinclient.EncryptReadReply{QueryID: q.QueryID}
	if q.ReadCap == nil || q.MessageBoxIndex == nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
		return r
	}
	id, err := q.ReadCap.DeriveBoxID(q.MessageBoxIndex)
	if err != nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidReadCapability
		return r
	}
	r.MessageCiphertext, r.EnvelopeDescriptor, r.EnvelopeHash = d.envelope(fakeEnvelope{BoxID: id.Bytes()})
	if r.NextMessageBoxIndex, err = q.MessageBoxIndex.NextIndex(); err != nil {
		r.ErrorCode = thinclient.ThinClientErrorInternalError
	}
	return r
}

func (d *Daemon) encryptWrite(q *thinclient.EncryptWrite) *thinclient.EncryptWriteReply {
	r := &thinclient.EncryptWriteReply{QueryID: q.QueryID}
	if q.WriteCap == nil || q.MessageBoxIndex == nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
		return r
	}
	if len(q.Plaintext) > d.Geometry.MaxPlaintextPayloadLength {
		r.ErrorCode = thinclient.ThinClientErrorPayloadTooLarge
		return r
	}
	id, err := q.WriteCap.DeriveBoxID(q.MessageBoxIndex)
	if err != nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidWriteCapability
		return r
	}
	r.MessageCiphertext, r.EnvelopeDescriptor, r.EnvelopeHash = d.envelope(fakeEnvelope{Write: true, BoxID: id.Bytes(), Plaintext: bytes.Clone(q.Plaintext)})
	if r.NextMessageBoxIndex, err = q.MessageBoxIndex.NextIndex(); err != nil {
		r.ErrorCode = thinclient.ThinClientErrorInternalError
	}
	return r
}

// envelope encodes a fake envelope: the descriptor carries the operation,
// the ciphertext is a random stand-in, the hash is of the descriptor.
func (d *Daemon) envelope(e fakeEnvelope) (ct, desc []byte, hash *[32]byte) {
	desc, err := thinclient.Marshal(&e)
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
func (d *Daemon) resend(q *thinclient.StartResendingEncryptedMessage) *thinclient.StartResendingEncryptedMessageReply {
	r := &thinclient.StartResendingEncryptedMessageReply{QueryID: q.QueryID}
	var e fakeEnvelope
	if q.EnvelopeHash == nil || thinclient.Unmarshal(q.EnvelopeDescriptor, &e) != nil || len(e.BoxID) != 32 || (q.ReadCap == nil) == (q.WriteCap == nil) {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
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
			r.ErrorCode = thinclient.ThinClientErrorStartResendingCancelled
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
					r.ErrorCode = thinclient.ReplicaErrorBoxAlreadyExists
				}
			} else {
				d.boxes[k] = stored{plaintext: e.Plaintext, tombstone: len(e.Plaintext) == 0}
			}
			d.mu.Unlock()
			return r
		case !ok:
			d.mu.Unlock()
			r.ErrorCode = thinclient.ReplicaErrorBoxIDNotFound
			continue
		case s.tombstone:
			d.mu.Unlock()
			r.ErrorCode = thinclient.ReplicaErrorTombstone
			return r
		}
		d.mu.Unlock()
		r.ErrorCode = thinclient.ThinClientSuccess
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
		return thinclient.ThinClientErrorInvalidRequest
	}
	d.mu.Lock()
	ch, ok := d.resends[*h]
	if ok {
		delete(d.resends, *h)
		close(ch)
	}
	d.mu.Unlock()
	return thinclient.ThinClientSuccess
}

// createEnvelopes chunks the payload into fake copy-stream envelopes, each
// a write of one destination box.
func (d *Daemon) createEnvelopes(q *thinclient.CreateCourierEnvelopesFromPayload) *thinclient.CreateCourierEnvelopesFromPayloadReply {
	r := &thinclient.CreateCourierEnvelopesFromPayloadReply{QueryID: q.QueryID}
	if q.DestWriteCap == nil || q.DestStartIndex == nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
		return r
	}
	idx := q.DestStartIndex
	payload := q.Payload
	for len(payload) > 0 {
		chunk := payload[:min(len(payload), copyChunk)]
		payload = payload[len(chunk):]
		id, err := q.DestWriteCap.DeriveBoxID(idx)
		if err != nil {
			r.ErrorCode = thinclient.ThinClientErrorInvalidWriteCapability
			return r
		}
		_, desc, _ := d.envelope(fakeEnvelope{Write: true, BoxID: id.Bytes(), Plaintext: bytes.Clone(chunk)})
		r.Envelopes = append(r.Envelopes, desc)
		if idx, err = idx.NextIndex(); err != nil {
			r.ErrorCode = thinclient.ThinClientErrorInternalError
			return r
		}
	}
	r.NextDestIndex = idx
	return r
}

// copyCommand replays the envelopes stored in the temporary stream, from
// its capability's own index on, into their destination boxes.
func (d *Daemon) copyCommand(q *thinclient.StartResendingCopyCommand) *thinclient.StartResendingCopyCommandReply {
	r := &thinclient.StartResendingCopyCommandReply{QueryID: q.QueryID}
	if q.WriteCap == nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidRequest
		return r
	}
	wcb, err := q.WriteCap.MarshalBinary()
	if err != nil {
		r.ErrorCode = thinclient.ThinClientErrorInvalidWriteCapability
		return r
	}
	h := blake2b.Sum256(wcb)
	cancelled := d.track(h)
	defer d.untrack(h)
	d.delay()
	select {
	case <-cancelled:
		r.ErrorCode = thinclient.ThinClientErrorStartResendingCancelled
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
		if thinclient.Unmarshal(s.plaintext, &e) != nil || !e.Write || len(e.BoxID) != 32 {
			r.ErrorCode = thinclient.ThinClientErrorCopyCommandFailed
			r.ReplicaErrorCode = thinclient.ReplicaErrorInvalidPayload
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
		r.ErrorCode = thinclient.ThinClientErrorCopyCommandFailed
	}
	return r
}

func key(b []byte) [32]byte {
	var k [32]byte
	copy(k[:], b)
	return k
}

// Dial connects a thinclient to the Daemon's socket.
func (d *Daemon) Dial(ctx context.Context) (*thinclient.Client, error) {
	if d.l == nil {
		return nil, errors.New("thintest: Daemon is not listening")
	}
	return thinclient.Dial(ctx, fmt.Sprintf("%s%s", thinclient.AddrPrefixUnix, d.Addr()))
}
