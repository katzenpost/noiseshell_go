//go:build pigeonhole

package thinclient

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// vectorsFile is the subset of the thin_client repository's
// testdata/vectors.json for the messages this package implements; see its
// provenance field.
const vectorsFile = "testdata/vectors.json"

type vector struct {
	Name  string `json:"name"`
	Key   string `json:"key"`
	Body  string `json:"body"`
	Frame string `json:"frame"`
}

type vectors struct {
	Provenance string   `json:"provenance"`
	Requests   []vector `json:"requests"`
	Responses  []vector `json:"responses"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Provenance, "katzenpost/thin_client") {
		t.Fatal("vectors without provenance")
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cborField finds the field of the struct pointed to by v whose cbor tag
// names key.
func cborField(t *testing.T, v any, key string) reflect.Value {
	t.Helper()
	rv := reflect.ValueOf(v).Elem()
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("cbor"), ",")
		if tag == key {
			return rv.Field(i)
		}
	}
	t.Fatalf("no field tagged %q in %s", key, rt)
	return reflect.Value{}
}

// checkVector checks one vector against envelope (a *Request or *Response):
// the body decodes into the inner type and re-encodes byte for byte, the
// frame decodes into the envelope with exactly that field set to the same
// value, and the envelope this package would send decodes to the same.
func checkVector(t *testing.T, envelope any, v vector) {
	t.Helper()
	body := unhex(t, v.Body)
	field := cborField(t, envelope, v.Key)
	inner := reflect.New(field.Type().Elem())
	if err := Unmarshal(body, inner.Interface()); err != nil {
		t.Fatalf("%s: body: %v", v.Name, err)
	}
	again, err := Marshal(inner.Interface())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, body) {
		t.Errorf("%s: body re-encodes differently:\n got %x\nwant %x", v.Name, again, body)
	}
	// The frame as the Go thin client writes it: every key, nulls for the
	// unset ones.
	fromFrame := reflect.New(reflect.TypeOf(envelope).Elem())
	if err := Unmarshal(unhex(t, v.Frame), fromFrame.Interface()); err != nil {
		t.Fatalf("%s: frame: %v", v.Name, err)
	}
	want := fieldIndex(t, envelope, v.Key)
	for i := 0; i < fromFrame.Elem().NumField(); i++ {
		if set := !fromFrame.Elem().Field(i).IsNil(); set != (i == want) {
			t.Errorf("%s: frame field %s set=%v", v.Name, fromFrame.Elem().Type().Field(i).Name, set)
		}
	}
	got, err := Marshal(cborField(t, fromFrame.Interface(), v.Key).Interface())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("%s: frame's %s differs from body", v.Name, v.Key)
	}
	// The envelope as this package sends it, decoded again.
	ours := reflect.New(reflect.TypeOf(envelope).Elem())
	cborField(t, ours.Interface(), v.Key).Set(inner)
	enc, err := Marshal(ours.Interface())
	if err != nil {
		t.Fatal(err)
	}
	back := reflect.New(reflect.TypeOf(envelope).Elem())
	if err := Unmarshal(enc, back.Interface()); err != nil {
		t.Fatal(err)
	}
	got, _ = Marshal(cborField(t, back.Interface(), v.Key).Interface())
	if !bytes.Equal(got, body) {
		t.Errorf("%s: our envelope does not round trip", v.Name)
	}
}

func fieldIndex(t *testing.T, envelope any, key string) int {
	t.Helper()
	rt := reflect.TypeOf(envelope).Elem()
	for i := 0; i < rt.NumField(); i++ {
		tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("cbor"), ",")
		if tag == key {
			return i
		}
	}
	t.Fatalf("no field tagged %q", key)
	return -1
}

func TestRequestVectors(t *testing.T) {
	vs := loadVectors(t)
	if len(vs.Requests) == 0 {
		t.Fatal("no request vectors")
	}
	seen := map[string]bool{}
	for _, v := range vs.Requests {
		checkVector(t, &Request{}, v)
		seen[v.Key] = true
	}
	// Every request this package can send is covered.
	rt := reflect.TypeOf(Request{})
	for i := 0; i < rt.NumField(); i++ {
		tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("cbor"), ",")
		if !seen[tag] {
			t.Errorf("request %s has no vector", tag)
		}
	}
	// Our Request carries only the key it sets.
	enc, err := Marshal(&Request{ThinClose: &ThinClose{}})
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "a16a7468696e5f636c6f7365a0"); !bytes.Equal(enc, want) {
		t.Errorf("ThinClose request %x, want %x", enc, want)
	}
}

func TestResponseVectors(t *testing.T) {
	vs := loadVectors(t)
	if len(vs.Responses) == 0 {
		t.Fatal("no response vectors")
	}
	seen := map[string]bool{}
	for _, v := range vs.Responses {
		checkVector(t, &Response{}, v)
		seen[v.Key] = true
	}
	rt := reflect.TypeOf(Response{})
	for i := 0; i < rt.NumField(); i++ {
		tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("cbor"), ",")
		if !seen[tag] {
			t.Errorf("response %s has no vector", tag)
		}
	}
}

// TestVectorValues checks what the decoded vectors say, beyond
// re-encoding: the geometry and status the handshake relies on, the error
// codes, and the frame of a reply decoded through ReadFrame.
func TestVectorValues(t *testing.T) {
	vs := loadVectors(t)
	byName := map[string]vector{}
	for _, v := range vs.Responses {
		byName[v.Name] = v
	}
	var status ConnectionStatusEvent
	if err := Unmarshal(unhex(t, byName["connection_status_event"].Body), &status); err != nil {
		t.Fatal(err)
	}
	if !status.IsConnected || status.PigeonholeGeometry == nil || status.PigeonholeGeometry.MaxPlaintextPayloadLength != 1553 ||
		status.SphinxGeometry == nil || status.SphinxGeometry.UserForwardPayloadLength != 2000 || status.PigeonholeGeometry.SignatureSchemeName != "Ed25519" {
		t.Fatalf("status %+v %+v", status, status.PigeonholeGeometry)
	}
	var offline ConnectionStatusEvent
	if err := Unmarshal(unhex(t, byName["connection_status_event_offline"].Body), &offline); err != nil {
		t.Fatal(err)
	}
	if offline.IsConnected {
		t.Fatal("offline status connected")
	}
	// A whole frame through the reader's path, with its length prefix.
	frame := unhex(t, byName["start_resending_encrypted_message_reply_err"].Frame)
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, byte(len(frame) >> 8), byte(len(frame))})
	buf.Write(frame)
	var r Response
	if err := ReadFrame(&buf, &r); err != nil {
		t.Fatal(err)
	}
	id, ok := r.queryID()
	if !ok || id == nil || r.StartResendingEncryptedMessageReply.ErrorCode == ThinClientSuccess {
		t.Fatalf("reply %+v", r.StartResendingEncryptedMessageReply)
	}
	if err := resendError(r.StartResendingEncryptedMessageReply.ErrorCode); err == nil {
		t.Fatal("no error for error reply")
	}
	var kp Response
	if err := Unmarshal(unhex(t, byName["new_keypair_reply"].Frame), &kp); err != nil {
		t.Fatal(err)
	}
	if kp.NewKeypairReply.WriteCap == nil || kp.NewKeypairReply.ReadCap == nil || kp.NewKeypairReply.FirstMessageIndex == nil {
		t.Fatal("keypair reply lost its capabilities")
	}
	// The read capability the daemon returns derives the same box as the
	// write capability: the capabilities were decoded, not just copied.
	wid, err := kp.NewKeypairReply.WriteCap.DeriveBoxID(kp.NewKeypairReply.FirstMessageIndex)
	if err != nil {
		t.Fatal(err)
	}
	rid, err := kp.NewKeypairReply.ReadCap.DeriveBoxID(kp.NewKeypairReply.FirstMessageIndex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wid.Bytes(), rid.Bytes()) {
		t.Fatal("write and read capability disagree")
	}
}

func TestErrorMapping(t *testing.T) {
	if thinError(ThinClientSuccess) != nil || resendError(ReplicaSuccess) != nil {
		t.Fatal("success is an error")
	}
	if err := resendError(ReplicaErrorBoxIDNotFound); err != ErrBoxIDNotFound {
		t.Fatalf("%v", err)
	}
	if err := resendError(ReplicaErrorTombstone); err != ErrTombstone {
		t.Fatalf("%v", err)
	}
	if err := resendError(ThinClientErrorStartResendingCancelled); err != ErrCancelled {
		t.Fatalf("%v", err)
	}
	if err := thinError(ThinClientErrorInvalidRequest); err.Error() != "kpclientd: Invalid request" {
		t.Fatalf("%v", err)
	}
	if s := ThinErrorString(200); !strings.Contains(s, "200") {
		t.Fatal(s)
	}
	err := copyCommandError(&StartResendingCopyCommandReply{ErrorCode: ThinClientErrorCopyCommandFailed, ReplicaErrorCode: ReplicaErrorStorageFull, FailedEnvelopeIndex: 3})
	if !strings.Contains(err.Error(), "storage full") || !strings.Contains(err.Error(), "index 3") {
		t.Fatal(err)
	}
	if copyCommandError(&StartResendingCopyCommandReply{}) != nil {
		t.Fatal("success copy is an error")
	}
}

func TestFrameLimits(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0xff, 0xff, 0xff, 0xff})
	var r Response
	if err := ReadFrame(&buf, &r); err == nil || !strings.Contains(err.Error(), "MaxMessageSize") {
		t.Fatalf("huge frame: %v", err)
	}
	buf.Reset()
	if err := WriteFrame(&buf, &Request{NewKeypair: &NewKeypair{Seed: make([]byte, SeedLength)}}); err != nil {
		t.Fatal(err)
	}
	if n := int(buf.Bytes()[3]) | int(buf.Bytes()[2])<<8; n != buf.Len()-LengthPrefixSize {
		t.Fatalf("prefix %d for %d bytes", n, buf.Len()-LengthPrefixSize)
	}
	var req Request
	if err := ReadFrame(&buf, &req); err != nil || req.NewKeypair == nil {
		t.Fatalf("%v %+v", err, req)
	}
}

// TestVoucherVectorValues checks the Contact Voucher vectors beyond their
// round trip: the long form's form byte, a reply's error code.
func TestVoucherVectorValues(t *testing.T) {
	vs := loadVectors(t)
	reqs := map[string]vector{}
	for _, v := range vs.Requests {
		reqs[v.Name] = v
	}
	var compact, long VoucherMint
	if err := Unmarshal(unhex(t, reqs["voucher_mint"].Body), &compact); err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(unhex(t, reqs["voucher_mint_long"].Body), &long); err != nil {
		t.Fatal(err)
	}
	if compact.Form != VoucherFormDefault || long.Form != VoucherFormLong || compact.DisplayName == "" {
		t.Fatalf("forms %d %d", compact.Form, long.Form)
	}
	resps := map[string]vector{}
	for _, v := range vs.Responses {
		resps[v.Name] = v
	}
	var r Response
	if err := Unmarshal(unhex(t, resps["voucher_open_reply_err"].Frame), &r); err != nil {
		t.Fatal(err)
	}
	if id, ok := r.queryID(); !ok || id == nil || r.VoucherOpenReply == nil {
		t.Fatalf("voucher_open_reply_err: %+v", r)
	}
	if err := thinError(r.VoucherOpenReply.ErrorCode); err == nil {
		t.Fatal("no error for an error reply")
	}
	var ok Response
	if err := Unmarshal(unhex(t, resps["voucher_mint_reply"].Frame), &ok); err != nil {
		t.Fatal(err)
	}
	if ok.VoucherMintReply == nil || len(ok.VoucherMintReply.Voucher) != 32 || ok.VoucherMintReply.ErrorCode != ThinClientSuccess {
		t.Fatalf("voucher_mint_reply %+v", ok.VoucherMintReply)
	}
}
