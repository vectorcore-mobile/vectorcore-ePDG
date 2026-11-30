package ikev2

// Subscribed PDN type, based on itskimffs/vectorcore-ePDG commit 44cfd81
// (pdnFamilies cases from its test); ipv4PDNAllowed is this ePDG's IPv4-only
// decision on top.

import "testing"

func TestPDNFamiliesSubscription(t *testing.T) {
	cases := []struct {
		name       string
		ue4, ue6   bool
		present    bool
		sub        uint8
		v4, v6, ok bool
		ipv4OK     bool
	}{
		{"no subscription, UE both", true, true, false, 0, true, true, true, true},
		{"no subscription, UE v6 (unchanged: not checked)", false, true, false, 0, false, true, true, true},
		{"no subscription, UE none", false, false, false, 0, true, false, true, true},
		{"IPv4, UE both", true, true, true, subPDNIPv4, true, false, true, true},
		{"IPv4, UE v4", true, false, true, subPDNIPv4, true, false, true, true},
		{"IPv4, UE v6 only", false, true, true, subPDNIPv4, false, false, false, false},
		{"IPv6, UE both", true, true, true, subPDNIPv6, false, true, true, false},
		{"IPv6, UE v4 only", true, false, true, subPDNIPv6, false, false, false, false},
		{"IPv6, UE none", false, false, true, subPDNIPv6, false, false, false, false},
		{"IPv4v6, UE both", true, true, true, subPDNIPv4v6, true, true, true, true},
		{"IPv4v6, UE v6", false, true, true, subPDNIPv4v6, false, true, true, false},
		{"IPv4_OR_IPv6, UE both", true, true, true, subPDNIPv4OrIPv6, true, false, true, true},
		{"IPv4_OR_IPv6, UE v6", false, true, true, subPDNIPv4OrIPv6, false, true, true, false},
		{"unknown value not enforced", true, true, true, 9, true, true, true, true},
	}
	for _, c := range cases {
		sa := &ikeSA{cpWantsIP: c.ue4, cpWantsIP6: c.ue6, subPDNType: c.sub, subPDNTypePresent: c.present}
		v4, v6, ok := sa.pdnFamilies()
		if v4 != c.v4 || v6 != c.v6 || ok != c.ok {
			t.Errorf("%s: pdnFamilies = %v %v %v, want %v %v %v", c.name, v4, v6, ok, c.v4, c.v6, c.ok)
		}
		if got := sa.ipv4PDNAllowed(); got != c.ipv4OK {
			t.Errorf("%s: ipv4PDNAllowed = %v, want %v", c.name, got, c.ipv4OK)
		}
	}
}
