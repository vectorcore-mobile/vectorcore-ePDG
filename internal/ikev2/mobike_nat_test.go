package ikev2

// MOBIKE and NAT traversal (RFC 4555 §3.5, RFC 7296 §2.23): the NAT detection
// payloads of UPDATE_SA_ADDRESSES decide whether ESP is UDP-encapsulated on the
// new path, independently of the IKE transport, which stays on port 4500 once
// the UE uses it.

import (
	"bytes"
	"net"
	"testing"

	"github.com/free5gc/ike/message"
)

// natDPayloads builds the UE's NAT detection payloads as the UE computes them:
// the source hash over the address it sends from, the destination hash over
// the address it sends to.
func natDPayloads(sa *ikeSA, ueSrc, epdgDst *net.UDPAddr) message.IKEPayloadContainer {
	var inner message.IKEPayloadContainer
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_SOURCE_IP, nil,
		natHash(sa.spiI, sa.spiR, ueSrc.IP, uint16(ueSrc.Port)))
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_DESTINATION_IP, nil,
		natHash(sa.spiI, sa.spiR, epdgDst.IP, uint16(epdgDst.Port)))
	return inner
}

func TestNatOnPath(t *testing.T) {
	sa := &ikeSA{spiI: 0x1111, spiR: 0x2222}
	ue := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4500}
	epdg := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4500}
	behindNAT := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 4500} // UE's own idea of its address

	encode := func(c message.IKEPayloadContainer) (uint8, []byte) {
		if len(c) == 0 {
			return 0, nil
		}
		b, err := c.Encode()
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		return uint8(c[0].Type()), b
	}
	cases := []struct {
		name          string
		payloads      message.IKEPayloadContainer
		wantNAT, want bool
	}{
		{"no payloads", nil, false, false},
		{"no NAT", natDPayloads(sa, ue, epdg), false, true},
		{"UE behind NAT", natDPayloads(sa, behindNAT, epdg), true, true},
		{"ePDG behind NAT", natDPayloads(sa, ue, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4500}), true, true},
	}
	for _, c := range cases {
		typ, plain := encode(c.payloads)
		nat, ok := natOnPath(typ, plain, sa.spiI, sa.spiR, ue, epdg.IP, epdg.Port)
		if nat != c.wantNAT || ok != c.want {
			t.Errorf("%s: natOnPath = (%v, %v), want (%v, %v)", c.name, nat, ok, c.wantNAT, c.want)
		}
	}
}

func (e *mobikeTestEnv) updateWithNATD(t *testing.T, from *net.UDPConn, ueClaims *net.UDPAddr) {
	t.Helper()
	inner := updateSAAddresses()
	inner = append(inner, natDPayloads(e.sa, ueClaims, e.srvConn.LocalAddr().(*net.UDPAddr))...)
	pkt, hdr := e.ueMessage(t, 5, false, inner)
	e.deliver(t, from, pkt, hdr)
}

// The UE moves from a path without NAT to one behind a NAT: the check records
// that ESP must be UDP-encapsulated on the new path.
func TestMobikeNATAppearsOnNewPath(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.natT = false

	e.updateWithNATD(t, e.ueNew, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 4500})
	readMsg(t, e.ueNew) // response
	readRequest(t, e.ueNew)

	if !e.sa.rrPending || !e.sa.rrNATT {
		t.Fatalf("rrPending=%v rrNATT=%v, want a check that moves the SAs with UDP encapsulation", e.sa.rrPending, e.sa.rrNATT)
	}
	if e.sa.natT {
		t.Fatal("encapsulation changed before the check completed")
	}
}

// The UE leaves the NAT: the hashes match, ESP goes back to plain ESP.
func TestMobikeNATDisappearsOnNewPath(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.natT = true

	e.updateWithNATD(t, e.ueNew, e.ueNew.LocalAddr().(*net.UDPAddr))
	readMsg(t, e.ueNew)
	readRequest(t, e.ueNew)

	if !e.sa.rrPending || e.sa.rrNATT {
		t.Fatalf("rrPending=%v rrNATT=%v, want a check that moves the SAs without UDP encapsulation", e.sa.rrPending, e.sa.rrNATT)
	}
}

// Without NAT detection payloads the encapsulation stays as it is.
func TestMobikeNoNATDKeepsEncapsulation(t *testing.T) {
	for _, natT := range []bool{false, true} {
		e := newMobikeTestEnv(t)
		e.sa.natT = natT
		e.startCheck(t)
		if e.sa.rrNATT != natT {
			t.Fatalf("natT=%v: rrNATT=%v, want it unchanged", natT, e.sa.rrNATT)
		}
	}
}

// The NAT status of the latest address wins when the UE moves again mid-check.
func TestMobikeNATFollowsLatestAddress(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.updateWithNATD(t, e.ueNew, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 4500})
	readMsg(t, e.ueNew)
	readRequest(t, e.ueNew)

	ueThird, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ueThird.Close()
	e.updateWithNATD(t, ueThird, ueThird.LocalAddr().(*net.UDPAddr))

	if e.sa.rrNATT {
		t.Fatal("rrNATT still reflects the previous address")
	}
}

// A UE that started on port 500 and sends UPDATE_SA_ADDRESSES on port 4500 is
// answered there with the non-ESP marker, and our COOKIE2 request follows it
// to port 4500, while the ESP encapsulation is decided separately.
func TestMobikeIKEFollowsPort4500(t *testing.T) {
	e := newMobikeTestEnv(t)
	srv4500, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srv4500.Close()
	e.srv.conn4500 = srv4500
	e.sa.natT, e.sa.ikeOn4500 = false, false

	pkt, hdr := e.ueMessage(t, 5, false, updateSAAddresses())
	e.srv.handleInformational(srv4500, e.ueNew.LocalAddr().(*net.UDPAddr), pkt, hdr)

	for i, what := range []string{"response", "COOKIE2 request"} {
		buf := make([]byte, 4096)
		_, from, err := e.ueNew.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("%s not received: %v", what, err)
		}
		if !bytes.Equal(buf[:4], []byte{0, 0, 0, 0}) {
			t.Fatalf("%s has no non-ESP marker", what)
		}
		if from.Port != srv4500.LocalAddr().(*net.UDPAddr).Port {
			t.Fatalf("%s came from port %d, want the 4500 socket", what, from.Port)
		}
		isResp := buf[4+19]&message.ResponseBitCheck != 0
		if isResp != (i == 0) {
			t.Fatalf("message %d: response flag %v", i, isResp)
		}
	}
	if !e.sa.ikeOn4500 {
		t.Fatal("ikeOn4500 not set after an authenticated request on port 4500")
	}
}
