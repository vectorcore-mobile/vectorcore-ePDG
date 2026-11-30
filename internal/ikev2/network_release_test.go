package ikev2

// Network-initiated release of the SWu tunnel (TS 24.302 §7.4.3.1), based on
// itskimffs/vectorcore-ePDG commit 2ebeabc: when the PGW has released the PDN
// connection, the UE gets an IKE SA Delete and the IKE SA is removed.

import (
	"testing"
	"time"

	"github.com/free5gc/ike/message"
)

func TestNetworkReleaseSendsIKEDelete(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.sessionID = "sess-1"
	msgID := e.sa.ourMsgID

	if !e.srv.ReleaseSessionByNetwork("sess-1", "test") {
		t.Fatal("ReleaseSessionByNetwork = false, want true")
	}

	req := readRequest(t, e.ueOld)
	if got := msgIDOf(req); got != msgID {
		t.Fatalf("IKE Delete message ID = %d, want %d", got, msgID)
	}
	innerType, plain, err := decryptSK(e.sa.saKey, req)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	var inner message.IKEPayloadContainer
	if err := inner.Decode(innerType, plain); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(inner) != 1 {
		t.Fatalf("payloads = %d, want 1 Delete", len(inner))
	}
	del, ok := inner[0].(*message.Delete)
	if !ok || del.ProtocolID != message.TypeIKE || del.NumberOfSPI != 0 {
		t.Fatalf("payload = %#v, want Delete for the IKE SA without SPIs", inner[0])
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still stored after the release")
	}
	if e.srv.ReleaseSessionByNetwork("sess-1", "test") {
		t.Fatal("second release of the same session = true, want false")
	}
}

// With a DPD probe outstanding the request window is full (RFC 7296 §2.3).
// The Delete must not reuse the probe's Message ID with other content (a UE
// that answered the probe would take it for a retransmission) nor go out as
// the next ID (dropped), so nothing is sent; the SA is still removed.
func TestNetworkReleaseWindowFullSendsNothing(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.sessionID = "sess-1"

	e.sa.mu.Lock()
	e.srv.sendDPDProbe(e.sa)
	e.sa.mu.Unlock()
	probe := readRequest(t, e.ueOld)
	next := e.sa.ourMsgID

	if !e.srv.ReleaseSessionByNetwork("sess-1", "test") {
		t.Fatal("ReleaseSessionByNetwork = false, want true")
	}
	if e.sa.ourMsgID != next {
		t.Fatalf("ourMsgID moved from %d to %d with the window full", next, e.sa.ourMsgID)
	}
	buf := make([]byte, 4096)
	_ = e.ueOld.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := e.ueOld.Read(buf); err == nil {
		t.Fatalf("UE received a message (msg_id %d) after the probe (msg_id %d)", msgIDOf(buf[:n]), msgIDOf(probe))
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still stored after the release")
	}
}

func TestNetworkReleaseUnknownSession(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.sessionID = "sess-1"
	if e.srv.ReleaseSessionByNetwork("other", "test") || e.srv.ReleaseSessionByNetwork("", "test") {
		t.Fatal("release of an unknown session = true, want false")
	}
	if e.srv.lookupSA(e.sa.spiI) == nil {
		t.Fatal("IKE SA of another session removed")
	}
}
