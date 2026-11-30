package ikev2

// IKEv2 runs with a request window of one (RFC 7296 §2.3): the UE drops a
// request with message ID N+1 while it has not seen N. A DPD probe sent to the
// old path after it died stays unanswered; the MOBIKE return routability
// check (RFC 4555 §3.7) must not go out as N+1 behind it, or a strict UE drops
// it and the IPsec SAs never move to the new address.

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/free5gc/ike/message"
)

type mobikeTestEnv struct {
	srv     *Server
	srvConn *net.UDPConn
	ueOld   *net.UDPConn // the path that died
	ueNew   *net.UDPConn // the path the UE moved to
	sa      *ikeSA
}

func newMobikeTestEnv(t *testing.T) *mobikeTestEnv {
	t.Helper()
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	env := &mobikeTestEnv{
		srv:     NewServer(&Config{ListenAddr: "127.0.0.1"}, slog.New(slog.NewTextHandler(io.Discard, nil))),
		srvConn: listen(),
		ueOld:   listen(),
		ueNew:   listen(),
	}
	env.srv.conn500 = env.srvConn

	key := randomKey(t, encrAesCbc256.KeyLen())
	integKey := randomKey(t, integSha256_128.KeyLen())
	env.sa = &ikeSA{
		saKey:         &ikeSAKey{encr: encrAesCbc256, integ: integSha256_128, SK_er: key, SK_ei: key, SK_ar: integKey, SK_ai: integKey},
		spiI:          0x1111,
		spiR:          0x2222,
		state:         ikeStateEstablished,
		mobikeEnabled: true,
		espProp:       &childProposal{},
		localIP:       net.IPv4(127, 0, 0, 1),
		remoteAddr:    env.ueOld.LocalAddr().(*net.UDPAddr),
		lastSeen:      time.Now(),
	}
	env.srv.storeSA(env.sa)
	return env
}

// ueMessage builds an encrypted INFORMATIONAL from the UE (the IKE initiator).
func (e *mobikeTestEnv) ueMessage(t *testing.T, msgID uint32, response bool, inner message.IKEPayloadContainer) ([]byte, *message.IKEHeader) {
	t.Helper()
	var plain []byte
	var next uint8
	if len(inner) > 0 {
		var err error
		if plain, err = inner.Encode(); err != nil {
			t.Fatalf("encode: %v", err)
		}
		next = uint8(inner[0].Type())
	}
	flags := uint8(message.InitiatorBitCheck)
	if response {
		flags |= message.ResponseBitCheck
	}
	totalLen, err := encryptedSKMessageLen(e.sa.saKey, len(plain))
	if err != nil {
		t.Fatalf("encryptedSKMessageLen: %v", err)
	}
	hdrBytes := buildIKEHeaderBytes(e.sa.spiI, e.sa.spiR, message.INFORMATIONAL, msgID, totalLen)
	hdrBytes[19] = flags
	pkt, err := encryptSK(e.sa.saKey, next, plain, hdrBytes)
	if err != nil {
		t.Fatalf("encryptSK: %v", err)
	}
	return pkt, &message.IKEHeader{InitiatorSPI: e.sa.spiI, ResponderSPI: e.sa.spiR,
		ExchangeType: message.INFORMATIONAL, Flags: flags, MessageID: msgID}
}

func (e *mobikeTestEnv) deliver(t *testing.T, from *net.UDPConn, pkt []byte, hdr *message.IKEHeader) {
	t.Helper()
	e.srv.handleInformational(e.srvConn, from.LocalAddr().(*net.UDPAddr), pkt, hdr)
}

// readMsg returns the next IKE message the UE receives on c.
func readMsg(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no message received: %v", err)
	}
	return buf[:n]
}

// readRequest skips responses and returns the next request from the ePDG.
func readRequest(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	for i := 0; i < 4; i++ {
		if m := readMsg(t, c); m[19]&message.ResponseBitCheck == 0 {
			return m
		}
	}
	t.Fatal("no request received")
	return nil
}

func msgIDOf(pkt []byte) uint32 { return binary.BigEndian.Uint32(pkt[20:24]) }

func updateSAAddresses() message.IKEPayloadContainer {
	var inner message.IKEPayloadContainer
	inner.BuildNotification(message.TypeNone, message.UPDATE_SA_ADDRESSES, nil, nil)
	return inner
}

// A DPD probe is outstanding on the dead path when the UE moves. The ePDG
// must resend that probe (same message ID) to the new address and send the
// COOKIE2 request only after the UE has answered it.
func TestMobikeWaitsForUnansweredDPDBeforeCOOKIE2(t *testing.T) {
	e := newMobikeTestEnv(t)

	e.srv.sendDPDProbe(e.sa)
	probe := readMsg(t, e.ueOld) // lost: the UE has already left this path
	probeID := msgIDOf(probe)

	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.deliver(t, e.ueNew, pkt, hdr)

	resent := readRequest(t, e.ueNew)
	if !bytes.Equal(resent, probe) {
		t.Fatalf("first request on the new path has message ID %d, want the unanswered probe (ID %d) resent unchanged",
			msgIDOf(resent), probeID)
	}

	pkt, hdr = e.ueMessage(t, probeID, true, nil)
	e.deliver(t, e.ueNew, pkt, hdr)

	cookieReq := readRequest(t, e.ueNew)
	if got := msgIDOf(cookieReq); got != probeID+1 {
		t.Fatalf("COOKIE2 request message ID = %d, want %d", got, probeID+1)
	}
	_, plain, err := decryptSK(e.sa.saKey, cookieReq)
	if err != nil {
		t.Fatalf("decrypt COOKIE2 request: %v", err)
	}
	if _, ok := notifyData(uint8(message.TypeN), plain, message.COOKIE2); !ok {
		t.Fatal("request after the probe's answer carries no COOKIE2")
	}
}

// With nothing outstanding the COOKIE2 request goes out at once.
func TestMobikeSendsCOOKIE2AtOnceWhenWindowOpen(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.ourMsgID = 3

	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.deliver(t, e.ueNew, pkt, hdr)

	req := readRequest(t, e.ueNew)
	if got := msgIDOf(req); got != 3 {
		t.Fatalf("COOKIE2 request message ID = %d, want 3", got)
	}
	if !e.sa.rrPending || e.sa.rrWaitPrev {
		t.Fatalf("rrPending=%v rrWaitPrev=%v, want a COOKIE2 check in flight", e.sa.rrPending, e.sa.rrWaitPrev)
	}
}

// A UE request clears the DPD probe state; the next probe must still be the
// unanswered request, not a new message ID.
func TestDPDRetransmitsUnansweredRequest(t *testing.T) {
	e := newMobikeTestEnv(t)

	e.srv.sendDPDProbe(e.sa)
	first := readMsg(t, e.ueOld)

	pkt, hdr := e.ueMessage(t, 5, false, nil) // UE's own liveness check
	e.deliver(t, e.ueOld, pkt, hdr)
	readMsg(t, e.ueOld) // our response to it

	e.srv.sendDPDProbe(e.sa)
	if again := readMsg(t, e.ueOld); !bytes.Equal(again, first) {
		t.Fatalf("second probe has message ID %d, want the unanswered one (ID %d) resent", msgIDOf(again), msgIDOf(first))
	}
	if e.sa.ourMsgID != msgIDOf(first)+1 {
		t.Fatalf("ourMsgID = %d, a new message ID was used", e.sa.ourMsgID)
	}
}

// A response that fails the integrity check must not open the window.
func TestForgedResponseDoesNotOpenWindow(t *testing.T) {
	e := newMobikeTestEnv(t)

	e.srv.sendDPDProbe(e.sa)
	probeID := msgIDOf(readMsg(t, e.ueOld))

	pkt, hdr := e.ueMessage(t, probeID, true, nil)
	pkt[len(pkt)-1] ^= 0xff
	e.deliver(t, e.ueOld, pkt, hdr)

	if e.sa.reqPacket == nil {
		t.Fatal("a response with a bad ICV cleared the outstanding request")
	}
	if e.sa.dpdSentAt.IsZero() {
		t.Fatal("a response with a bad ICV counted as a DPD answer")
	}

	pkt, hdr = e.ueMessage(t, probeID, true, nil)
	e.deliver(t, e.ueOld, pkt, hdr)
	if e.sa.reqPacket != nil || !e.sa.dpdSentAt.IsZero() {
		t.Fatal("a valid response did not clear the outstanding probe")
	}
}
