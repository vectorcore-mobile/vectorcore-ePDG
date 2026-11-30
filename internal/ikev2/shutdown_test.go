package ikev2

// Release of all sessions on shutdown, based on itskimffs/vectorcore-ePDG
// commit 3ee959f.

import (
	"testing"
	"time"

	"github.com/free5gc/ike/message"
)

// An established SA gets an IKE SA Delete and is removed; an SA already being
// deleted is left to whoever is deleting it.
func TestReleaseAllSessions(t *testing.T) {
	e := newMobikeTestEnv(t)
	deleting := &ikeSA{spiI: 0x3333, spiR: 0x4444, state: ikeStateDeleting}
	e.srv.storeSA(deleting)

	if n := e.srv.ReleaseAllSessions(time.Second); n != 1 {
		t.Fatalf("ReleaseAllSessions = %d, want 1", n)
	}

	req := readRequest(t, e.ueOld)
	innerType, plain, err := decryptSK(e.sa.saKey, req)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	var inner message.IKEPayloadContainer
	if err := inner.Decode(innerType, plain); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if del, ok := inner[0].(*message.Delete); !ok || del.ProtocolID != message.TypeIKE {
		t.Fatalf("payload = %#v, want Delete for the IKE SA", inner[0])
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("released IKE SA still stored")
	}
	if e.srv.lookupSA(deleting.spiI) == nil {
		t.Fatal("an SA already being deleted was torn down again")
	}
}

// With a request of ours outstanding, no IKE Delete is sent (RFC 7296 §2.3),
// but the SA is still released.
func TestReleaseAllSessionsWindowFull(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.srv.sendDPDProbe(e.sa)
	readRequest(t, e.ueOld)

	if n := e.srv.ReleaseAllSessions(time.Second); n != 1 {
		t.Fatalf("ReleaseAllSessions = %d, want 1", n)
	}
	buf := make([]byte, 4096)
	_ = e.ueOld.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := e.ueOld.Read(buf); err == nil {
		t.Fatalf("UE received msg_id %d with our window full", msgIDOf(buf[:n]))
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still stored after the release")
	}
}

func TestReleaseAllSessionsNone(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.srv.deleteSA(e.sa.spiI)
	if n := e.srv.ReleaseAllSessions(time.Second); n != 0 {
		t.Fatalf("ReleaseAllSessions with no SAs = %d, want 0", n)
	}
}
