package ikev2

// NAT detection at IKE_SA_INIT (RFC 7296 §2.23): a NAT on either side of the
// path must be detected, and the ePDG's verdict must match the UE's, which
// the UE reaches from the NAT_DETECTION_SOURCE_IP the ePDG sends.

import (
	"net"
	"testing"

	"github.com/free5gc/ike/message"
)

func natNotify(typ uint16, data []byte) *message.Notification {
	return &message.Notification{NotifyMessageType: typ, NotificationData: data}
}

func TestDetectNAT(t *testing.T) {
	// The IKE_SA_INIT request is hashed with SPIr = 0 (RFC 7296 §2.23).
	const spiI, spiR = 0x1111, 0
	ue := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 500}          // as the packet arrived
	epdg := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 500}          // our listening address
	epdgPublic := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 500} // what a UE behind our 1:1 NAT dials
	ueBehindNAT := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 500}

	src := func(a *net.UDPAddr) *message.Notification {
		return natNotify(message.NAT_DETECTION_SOURCE_IP, natHash(spiI, spiR, a.IP, uint16(a.Port)))
	}
	dst := func(a *net.UDPAddr) *message.Notification {
		return natNotify(message.NAT_DETECTION_DESTINATION_IP, natHash(spiI, spiR, a.IP, uint16(a.Port)))
	}

	cases := []struct {
		name     string
		notifies []*message.Notification
		local    *net.UDPAddr
		want     bool
	}{
		{"no NAT", []*message.Notification{src(ue), dst(epdg)}, epdg, false},
		{"no NAT-D payloads", nil, epdg, false},
		{"UE behind NAT", []*message.Notification{src(ueBehindNAT), dst(epdg)}, epdg, true},
		{"ePDG behind NAT", []*message.Notification{src(ue), dst(epdgPublic)}, epdg, true},
		{"only the destination payload, ePDG behind NAT", []*message.Notification{dst(epdgPublic)}, epdg, true},
		// RFC 7296 §2.23: a multihomed UE sends one source hash per address;
		// no NAT as long as one of them matches.
		{"multihomed UE, one source matches", []*message.Notification{src(ueBehindNAT), src(ue), dst(epdg)}, epdg, false},
		{"multihomed UE, none matches", []*message.Notification{src(ueBehindNAT), src(&net.UDPAddr{IP: net.IPv4(10, 1, 1, 1), Port: 500}), dst(epdg)}, epdg, true},
		// Default ListenAddr 0.0.0.0: our own source hash covers 0.0.0.0, so
		// every UE concludes there is a NAT and UDP-encapsulates ESP. The
		// ePDG must reach the same verdict.
		{"wildcard listen address", []*message.Notification{src(ue), dst(epdg)}, &net.UDPAddr{IP: net.IPv4zero, Port: 500}, true},
	}
	for _, c := range cases {
		if got := detectNAT(c.notifies, ue, c.local, spiI); got != c.want {
			t.Errorf("%s: detectNAT = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestDetectNATZeroResponderSPI: a UE without a NAT hashes SPIr = 0 in its
// IKE_SA_INIT request, since it does not know the responder SPI yet. Such a UE
// must not be seen as NATed. Regression for the SPIr the ePDG generated being
// hashed instead (credit: itskimffs/vectorcore-ePDG commit 7db8279).
func TestDetectNATZeroResponderSPI(t *testing.T) {
	const spiI, ourSPIr = 0x1111, 0x2222
	ue := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 500}
	epdg := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 500}

	asUESends := []*message.Notification{
		natNotify(message.NAT_DETECTION_SOURCE_IP, natHash(spiI, 0, ue.IP, uint16(ue.Port))),
		natNotify(message.NAT_DETECTION_DESTINATION_IP, natHash(spiI, 0, epdg.IP, uint16(epdg.Port))),
	}
	if detectNAT(asUESends, ue, epdg, spiI) {
		t.Fatal("UE without NAT, hashes with SPIr = 0: detectNAT = true, want false")
	}

	withOurSPIr := []*message.Notification{
		natNotify(message.NAT_DETECTION_SOURCE_IP, natHash(spiI, ourSPIr, ue.IP, uint16(ue.Port))),
		natNotify(message.NAT_DETECTION_DESTINATION_IP, natHash(spiI, ourSPIr, epdg.IP, uint16(epdg.Port))),
	}
	if !detectNAT(withOurSPIr, ue, epdg, spiI) {
		t.Fatal("hashes over a non-zero SPIr cannot come from an IKE_SA_INIT request and must not match")
	}
}

// MOBIKE uses the same rules: a multihomed UE announcing several source
// addresses is not behind a NAT when one of them matches.
func TestNatOnPathMultihomed(t *testing.T) {
	sa := &ikeSA{spiI: 0x1111, spiR: 0x2222}
	ue := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4500}
	epdg := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4500}

	var inner message.IKEPayloadContainer
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_SOURCE_IP, nil,
		natHash(sa.spiI, sa.spiR, net.IPv4(10, 0, 0, 5), 4500))
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_SOURCE_IP, nil,
		natHash(sa.spiI, sa.spiR, ue.IP, uint16(ue.Port)))
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_DESTINATION_IP, nil,
		natHash(sa.spiI, sa.spiR, epdg.IP, uint16(epdg.Port)))
	plain, err := inner.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	nat, ok := natOnPath(uint8(inner[0].Type()), plain, sa.spiI, sa.spiR, ue, epdg.IP, epdg.Port)
	if nat || !ok {
		t.Fatalf("natOnPath = (%v, %v), want (false, true)", nat, ok)
	}
}
