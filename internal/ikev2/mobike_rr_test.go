package ikev2

// MOBIKE UPDATE_SA_ADDRESSES handling and the return routability check
// (RFC 4555 §3.5, §3.7, §3.9). Moving the kernel SAs after a successful
// check (migrateMobikeXFRM) needs CAP_NET_ADMIN and is not exercised here:
// each test stops at the decision before it.

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/free5gc/ike/message"
)

// respNotify reports whether the encrypted message pkt carries a notify of the given type.
func respNotify(t *testing.T, sa *ikeSA, pkt []byte, notify uint16) ([]byte, bool) {
	t.Helper()
	innerType, plain, err := decryptSK(sa.saKey, pkt)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	return notifyData(innerType, plain, notify)
}

// startCheck has the UE announce ueNew and returns the COOKIE2 request it receives there.
func (e *mobikeTestEnv) startCheck(t *testing.T) []byte {
	t.Helper()
	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.deliver(t, e.ueNew, pkt, hdr)
	resp := readMsg(t, e.ueNew)
	if resp[19]&message.ResponseBitCheck == 0 {
		t.Fatal("UPDATE_SA_ADDRESSES was not answered first")
	}
	req := readRequest(t, e.ueNew)
	if _, ok := respNotify(t, e.sa, req, message.COOKIE2); !ok {
		t.Fatal("return routability request carries no COOKIE2")
	}
	return req
}

func (e *mobikeTestEnv) answer(t *testing.T, from *net.UDPConn, msgID uint32, cookie []byte) {
	t.Helper()
	var inner message.IKEPayloadContainer
	if cookie != nil {
		inner.BuildNotification(message.TypeNone, message.COOKIE2, nil, cookie)
	}
	pkt, hdr := e.ueMessage(t, msgID, true, inner)
	e.deliver(t, from, pkt, hdr)
}

// The response to UPDATE_SA_ADDRESSES carries NAT detection for the new
// path and the UE's own COOKIE2 copied unchanged (§3.5).
func TestMobikeUpdateResponseCopiesCOOKIE2AndAddsNATD(t *testing.T) {
	e := newMobikeTestEnv(t)
	ueCookie := []byte("ue-cookie2-value")

	inner := updateSAAddresses()
	inner.BuildNotification(message.TypeNone, message.COOKIE2, nil, ueCookie)
	pkt, hdr := e.ueMessage(t, 5, false, inner)
	e.deliver(t, e.ueNew, pkt, hdr)

	resp := readMsg(t, e.ueNew)
	if resp[19]&message.ResponseBitCheck == 0 || msgIDOf(resp) != 5 {
		t.Fatalf("first message is not the response to request 5 (flags %#x, ID %d)", resp[19], msgIDOf(resp))
	}
	if got, ok := respNotify(t, e.sa, resp, message.COOKIE2); !ok || string(got) != string(ueCookie) {
		t.Fatalf("COOKIE2 in response = %q (present %v), want %q", got, ok, ueCookie)
	}
	ueAddr := e.ueNew.LocalAddr().(*net.UDPAddr)
	wantDst := natHash(e.sa.spiI, e.sa.spiR, ueAddr.IP, uint16(ueAddr.Port))
	if got, ok := respNotify(t, e.sa, resp, message.NAT_DETECTION_DESTINATION_IP); !ok || string(got) != string(wantDst) {
		t.Fatal("NAT_DETECTION_DESTINATION_IP missing or not computed over the new address")
	}
	if _, ok := respNotify(t, e.sa, resp, message.NAT_DETECTION_SOURCE_IP); !ok {
		t.Fatal("NAT_DETECTION_SOURCE_IP missing")
	}
}

// §3.7: an answer whose COOKIE2 does not match closes the IKE SA.
func TestMobikeCOOKIE2MismatchClosesIKESA(t *testing.T) {
	e := newMobikeTestEnv(t)
	req := e.startCheck(t)

	e.answer(t, e.ueNew, msgIDOf(req), []byte("not-the-cookie!!"))

	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still present after a COOKIE2 mismatch")
	}
	if e.sa.rrPending {
		t.Fatal("return routability check still pending")
	}
}

// An answer without any COOKIE2 is treated as a mismatch.
func TestMobikeMissingCOOKIE2ClosesIKESA(t *testing.T) {
	e := newMobikeTestEnv(t)
	req := e.startCheck(t)

	e.answer(t, e.ueNew, msgIDOf(req), nil)

	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still present after an answer without COOKIE2")
	}
}

// §3.9: NO_NATS_ALLOWED that does not match the packet's addresses is refused
// with UNEXPECTED_NAT_DETECTED, and no check starts.
func TestMobikeNoNatsAllowedMismatchRefused(t *testing.T) {
	e := newMobikeTestEnv(t)
	ueAddr := e.ueNew.LocalAddr().(*net.UDPAddr)
	srvAddr := e.srvConn.LocalAddr().(*net.UDPAddr)

	noNats := make([]byte, 12)
	copy(noNats[0:4], net.IPv4(10, 0, 0, 9).To4()) // not the source the packet came from
	copy(noNats[4:8], srvAddr.IP.To4())
	binary.BigEndian.PutUint16(noNats[8:], uint16(ueAddr.Port))
	binary.BigEndian.PutUint16(noNats[10:], uint16(srvAddr.Port))

	inner := updateSAAddresses()
	inner.BuildNotification(message.TypeNone, message.NO_NATS_ALLOWED, nil, noNats)
	pkt, hdr := e.ueMessage(t, 5, false, inner)
	e.deliver(t, e.ueNew, pkt, hdr)

	resp := readMsg(t, e.ueNew)
	if _, ok := respNotify(t, e.sa, resp, message.UNEXPECTED_NAT_DETECTED); !ok {
		t.Fatal("response does not carry UNEXPECTED_NAT_DETECTED")
	}
	if e.sa.rrPending {
		t.Fatal("a return routability check started despite the refusal")
	}
}

// NO_NATS_ALLOWED that matches the packet is accepted and the check starts.
func TestMobikeNoNatsAllowedMatchAccepted(t *testing.T) {
	e := newMobikeTestEnv(t)
	ueAddr := e.ueNew.LocalAddr().(*net.UDPAddr)
	srvAddr := e.srvConn.LocalAddr().(*net.UDPAddr)

	noNats := make([]byte, 12)
	copy(noNats[0:4], ueAddr.IP.To4())
	copy(noNats[4:8], srvAddr.IP.To4())
	binary.BigEndian.PutUint16(noNats[8:], uint16(ueAddr.Port))
	binary.BigEndian.PutUint16(noNats[10:], uint16(srvAddr.Port))

	inner := updateSAAddresses()
	inner.BuildNotification(message.TypeNone, message.NO_NATS_ALLOWED, nil, noNats)
	pkt, hdr := e.ueMessage(t, 5, false, inner)
	e.deliver(t, e.ueNew, pkt, hdr)

	resp := readMsg(t, e.ueNew)
	if _, ok := respNotify(t, e.sa, resp, message.UNEXPECTED_NAT_DETECTED); ok {
		t.Fatal("matching NO_NATS_ALLOWED was refused")
	}
	if !e.sa.rrPending {
		t.Fatal("no return routability check started")
	}
}

// The kernel SAs cannot change address family in place: v4 → v6 is refused
// with UNACCEPTABLE_ADDRESSES.
func TestMobikeAddressFamilyChangeRefused(t *testing.T) {
	e := newMobikeTestEnv(t)
	srv6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer srv6.Close()
	ue6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ue6.Close()

	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.srv.handleInformational(srv6, ue6.LocalAddr().(*net.UDPAddr), pkt, hdr)

	resp := readMsg(t, ue6)
	if _, ok := respNotify(t, e.sa, resp, message.UNACCEPTABLE_ADDRESSES); !ok {
		t.Fatal("response does not carry UNACCEPTABLE_ADDRESSES")
	}
	if e.sa.rrPending {
		t.Fatal("a return routability check started for another address family")
	}
}

// An UPDATE_SA_ADDRESSES from the address already in use needs no check.
func TestMobikeUpdateForCurrentPathStartsNoCheck(t *testing.T) {
	e := newMobikeTestEnv(t)

	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.deliver(t, e.ueOld, pkt, hdr)
	readMsg(t, e.ueOld) // the response

	if e.sa.rrPending {
		t.Fatal("a return routability check started for the current path")
	}
}

// §3.7: the address changes again during the check. The outstanding request
// goes to the latest address too; since its answer cannot tell which address
// works, a new request checks the latest one instead of moving the SAs.
func TestMobikeAddressChangeDuringCheckRechecksLatest(t *testing.T) {
	e := newMobikeTestEnv(t)
	ueThird, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ueThird.Close()

	first := e.startCheck(t)

	pkt, hdr := e.ueMessage(t, 6, false, updateSAAddresses())
	e.deliver(t, ueThird, pkt, hdr)
	readMsg(t, ueThird) // the response
	resent := readRequest(t, ueThird)
	if msgIDOf(resent) != msgIDOf(first) {
		t.Fatalf("request to the latest address has ID %d, want the outstanding one (%d)", msgIDOf(resent), msgIDOf(first))
	}

	cookie, _ := respNotify(t, e.sa, first, message.COOKIE2)
	e.answer(t, ueThird, msgIDOf(first), cookie)

	recheck := readRequest(t, ueThird)
	if msgIDOf(recheck) != msgIDOf(first)+1 {
		t.Fatalf("recheck has ID %d, want %d", msgIDOf(recheck), msgIDOf(first)+1)
	}
	newCookie, ok := respNotify(t, e.sa, recheck, message.COOKIE2)
	if !ok || string(newCookie) == string(cookie) {
		t.Fatal("recheck does not carry a fresh COOKIE2")
	}
	if !sameUDPAddr(e.sa.rrAddr, ueThird.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("recheck targets %v, want the latest address", e.sa.rrAddr)
	}
	if !sameUDPAddr(e.sa.remoteAddr, e.ueOld.LocalAddr().(*net.UDPAddr)) {
		t.Fatal("SAs moved on an answer that does not prove the address")
	}
}

// No answer: the request is retransmitted, and after rrMaxTries the check is
// given up with the SAs left on the old address.
func TestMobikeCheckGivesUpWithoutAnswer(t *testing.T) {
	e := newMobikeTestEnv(t)
	req := e.startCheck(t)
	id := msgIDOf(req)

	for i := 1; i < rrMaxTries; i++ {
		e.srv.rrTimerFired(e.sa, id)
		if again := readRequest(t, e.ueNew); msgIDOf(again) != id {
			t.Fatalf("retransmission %d has ID %d, want %d", i, msgIDOf(again), id)
		}
	}
	e.srv.rrTimerFired(e.sa, id)

	if e.sa.rrPending {
		t.Fatal("check still pending after the last try")
	}
	if !sameUDPAddr(e.sa.remoteAddr, e.ueOld.LocalAddr().(*net.UDPAddr)) {
		t.Fatal("SAs moved without an answer")
	}
	if e.srv.lookupSA(e.sa.spiI) == nil {
		t.Fatal("IKE SA closed; an unanswered check must only leave the SAs where they are")
	}
	if e.sa.reqPacket == nil || e.sa.reqMsgID != id {
		t.Fatal("the unanswered COOKIE2 request is no longer tracked as outstanding")
	}
}
