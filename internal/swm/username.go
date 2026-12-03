package swm

import (
	"strings"

	"vectorcore-epdg/internal/config"
)

// UserIdentity is what the ePDG knows about the user of an SWm session.
type UserIdentity struct {
	IMSI string // permanent IMSI, "" when not known
	NAI  string // name the UE logged in with, possibly a temporary one
}

// permanentUserName returns the User-Name of an STR: the permanent identity
// "<IMSI>@<home realm>", without the leading digit of a login name (TS 29.273
// clause 7.1.2.3.1). It is "" when the IMSI is not known, and the IMSI alone
// when the home realm is not.
func permanentUserName(user UserIdentity, epdg config.EPDGConfig) string {
	imsi, ok := permanentIMSIFromUserName(user.IMSI)
	if !ok {
		return ""
	}
	if realm := homeRealm(imsi, user.NAI, epdg); realm != "" {
		return imsi + "@" + realm
	}
	return imsi
}

// homeRealm takes the realm from the login name. Failing that it builds the
// realm of the ePDG's own network, but only for that network's subscribers.
func homeRealm(imsi, nai string, epdg config.EPDGConfig) string {
	local, realm, _ := strings.Cut(nai, "@")
	// Decorated NAI (TS 23.003 clause 19.3.3): "<home realm>!<user>@<visited
	// realm>", possibly with more realms in front.
	if parts := strings.Split(local, "!"); len(parts) > 1 {
		realm = parts[len(parts)-2]
	}
	if strings.HasPrefix(strings.ToLower(realm), "nai.epc.") {
		return realm
	}
	mcc, mnc := epdg.MCC, epdg.MNC
	if epdg.MNCLength == 2 && len(mnc) == 3 {
		mnc = strings.TrimPrefix(mnc, "0")
	}
	if len(mcc) != 3 || len(mnc) != epdg.MNCLength || !strings.HasPrefix(imsi, mcc+mnc) {
		return ""
	}
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return "nai.epc.mnc" + mnc + ".mcc" + mcc + ".3gppnetwork.org"
}
