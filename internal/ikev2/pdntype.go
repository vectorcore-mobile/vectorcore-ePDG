package ikev2

// Subscribed PDN type from SWm, applied to the PDN connection.
//
// Based on itskimffs/vectorcore-ePDG commit 44cfd81 ("Limit the S2b PDN type
// to the subscribed PDN-Type from SWm"), reduced to what an IPv4-only ePDG
// can do: the fork also sets up IPv6 and IPv4v6 PDN connections.

import "fmt"

// Subscribed PDN types in the APN-Configuration (TS 29.272 §7.3.62).
const (
	subPDNIPv4       uint8 = 0
	subPDNIPv6       uint8 = 1
	subPDNIPv4v6     uint8 = 2
	subPDNIPv4OrIPv6 uint8 = 3

	// notifyPDNConnectionRejection is the Private Notify Message - Error Type
	// for a PDN connection the network does not accept (TS 24.302 §8.1.2.2,
	// §7.4.1.2).
	notifyPDNConnectionRejection uint16 = 8192
)

// pdnFamilies returns the IP families of the PDN connection: those the UE asked
// for in CFG_REQUEST (IPv4 when it asked for neither), restricted by the
// subscribed PDN type when the AAA sent one (TS 23.401 §5.3.1.1, TS 24.302
// §7.4.1.1). ok is false when nothing the UE asked for is allowed.
//
//   - IPv4 / IPv6: only that family.
//   - IPv4v6: what the UE asked for.
//   - IPv4_OR_IPv6: one family; IPv4 when the UE asked for both.
//
// An unknown subscribed value is not enforced. From
// itskimffs/vectorcore-ePDG commit 44cfd81.
func (sa *ikeSA) pdnFamilies() (v4, v6, ok bool) {
	v4, v6 = sa.cpWantsIP, sa.cpWantsIP6
	if !v4 && !v6 {
		v4 = true
	}
	if !sa.subPDNTypePresent {
		return v4, v6, true
	}
	switch sa.subPDNType {
	case subPDNIPv4:
		v6 = false
	case subPDNIPv6:
		v4 = false
	case subPDNIPv4OrIPv6:
		if v4 {
			v6 = false
		}
	}
	return v4, v6, v4 || v6
}

// ipv4PDNAllowed reports whether this ePDG, which sets up IPv4 PDN connections
// only, may set one up for the UE. Without a subscribed PDN type the UE's
// request is not checked (as before). With one, the IPv4 connection must be
// within what the UE asked for and the subscription allows; otherwise the PDN
// connection is rejected (TS 24.302 §7.4.1.2) instead of handing the UE an
// address family it was not subscribed to or did not ask for.
func (sa *ikeSA) ipv4PDNAllowed() bool {
	v4, _, ok := sa.pdnFamilies()
	if !ok {
		return false
	}
	return v4 || !sa.subPDNTypePresent
}

func subscribedPDNTypeName(t uint8) string {
	switch t {
	case subPDNIPv4:
		return "IPv4"
	case subPDNIPv6:
		return "IPv6"
	case subPDNIPv4v6:
		return "IPv4v6"
	case subPDNIPv4OrIPv6:
		return "IPv4_OR_IPv6"
	}
	return fmt.Sprintf("unknown(%d)", t)
}
