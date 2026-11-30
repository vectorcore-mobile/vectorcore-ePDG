package ikev2

// Liveness and DPD retransmission (RFC 7296 §2.1, §2.4). Based on
// itskimffs/vectorcore-ePDG commit e2905ed: only a message that passed the
// integrity check proves the UE is alive, and an unanswered DPD probe is
// retransmitted unchanged until the DPD timeout.

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// A request with a bad ICV must neither count as a sign of life nor clear the
// outstanding DPD probe; a valid one does both.
func TestForgedRequestDoesNotCountAsAlive(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.srv.sendDPDProbe(e.sa)
	readMsg(t, e.ueOld)

	old := time.Now().Add(-time.Hour)
	e.sa.lastSeen = old

	pkt, hdr := e.ueMessage(t, 5, false, nil)
	pkt[len(pkt)-1] ^= 0xff
	e.deliver(t, e.ueOld, pkt, hdr)
	if !e.sa.lastSeen.Equal(old) {
		t.Fatal("a request with a bad ICV updated lastSeen")
	}
	if e.sa.dpdSentAt.IsZero() {
		t.Fatal("a request with a bad ICV cleared the outstanding DPD probe")
	}

	pkt, hdr = e.ueMessage(t, 5, false, nil)
	e.deliver(t, e.ueOld, pkt, hdr)
	if !e.sa.lastSeen.After(old) {
		t.Fatal("a valid request did not update lastSeen")
	}
	if !e.sa.dpdSentAt.IsZero() {
		t.Fatal("a valid request did not clear the DPD timer")
	}
	if e.sa.reqPacket == nil {
		t.Fatal("the unanswered probe was dropped; it must stay for retransmission")
	}
}

// An unanswered probe is retransmitted bitwise identical, with its Message ID,
// and no new Message ID is used.
func TestDPDProbeRetransmittedUnchanged(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.srv.sendDPDProbe(e.sa)
	first := readMsg(t, e.ueOld)
	next := e.sa.ourMsgID
	firstTx := e.sa.dpdLastTx

	time.Sleep(time.Millisecond)
	e.srv.retransmitDPDProbe(e.sa)
	again := readMsg(t, e.ueOld)
	if !bytes.Equal(again, first) {
		t.Fatalf("retransmission differs from the probe (msg_id %d vs %d)", msgIDOf(again), msgIDOf(first))
	}
	if e.sa.ourMsgID != next {
		t.Fatalf("ourMsgID moved from %d to %d on a retransmission", next, e.sa.ourMsgID)
	}
	if !e.sa.dpdLastTx.After(firstTx) {
		t.Fatal("dpdLastTx not updated by the retransmission")
	}
}

// Once the UE has answered, nothing is retransmitted.
func TestDPDProbeNotRetransmittedAfterAnswer(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.srv.sendDPDProbe(e.sa)
	probeID := msgIDOf(readMsg(t, e.ueOld))

	pkt, hdr := e.ueMessage(t, probeID, true, nil)
	e.deliver(t, e.ueOld, pkt, hdr)

	e.srv.retransmitDPDProbe(e.sa)
	buf := make([]byte, 4096)
	_ = e.ueOld.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := e.ueOld.Read(buf); err == nil {
		t.Fatalf("UE received msg_id %d after answering the probe", msgIDOf(buf[:n]))
	}
}

// An IKE_AUTH packet that fails the integrity check must not move the SA to
// its source address or count as a sign of life.
func TestIKEAuthForgedPacketDoesNotMoveSA(t *testing.T) {
	srv, srvConn, ueConn, sa := retransmitTestSetup(t)
	ueAddr := ueConn.LocalAddr().(*net.UDPAddr)
	sa.remoteAddr = ueAddr
	forger := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ueAddr.Port + 1}

	pkt, hdr := ueRequest(t, sa, 1, []byte("forged"))
	pkt[len(pkt)-1] ^= 0xff
	srv.handleIKEAuth(srvConn, forger, pkt, hdr, false)

	if !sa.remoteAddr.IP.Equal(ueAddr.IP) || sa.remoteAddr.Port != ueAddr.Port {
		t.Fatalf("remoteAddr = %v after a forged IKE_AUTH from %v, want %v", sa.remoteAddr, forger, ueAddr)
	}
	if !sa.lastSeen.IsZero() {
		t.Fatal("a forged IKE_AUTH updated lastSeen")
	}
}
