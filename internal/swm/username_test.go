package swm

import (
	"context"
	"testing"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/diameter"
)

func TestPermanentUserName(t *testing.T) {
	const imsi = "311435300070599"
	const realm = "nai.epc.mnc435.mcc311.3gppnetwork.org"
	home := config.EPDGConfig{MCC: "311", MNC: "435", MNCLength: 3}
	home2 := config.EPDGConfig{MCC: "234", MNC: "15", MNCLength: 2}
	home2padded := config.EPDGConfig{MCC: "234", MNC: "015", MNCLength: 2}
	tests := []struct {
		name string
		user UserIdentity
		epdg config.EPDGConfig
		want string
	}{
		{"EAP-AKA login", UserIdentity{imsi, "0" + imsi + "@" + realm}, home, imsi + "@" + realm},
		{"EAP-AKA' login", UserIdentity{imsi, "6" + imsi + "@" + realm}, home, imsi + "@" + realm},
		{"temporary name", UserIdentity{imsi, "2abcDEF@" + realm}, home, imsi + "@" + realm},
		{"roaming user keeps its own realm", UserIdentity{"234150999999999", "0234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org"}, home, "234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org"},
		{"decorated name: home realm, not visited", UserIdentity{"234150999999999", "nai.epc.mnc015.mcc234.3gppnetwork.org!0234150999999999@" + realm}, home, "234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org"},
		{"two decorations", UserIdentity{imsi, "x.example!" + realm + "!0" + imsi + "@visited.example"}, home, imsi + "@" + realm},
		{"no realm, home user", UserIdentity{imsi, "0" + imsi}, home, imsi + "@" + realm},
		{"other realm, home user", UserIdentity{imsi, "0" + imsi + "@wlan.mnc435.mcc311.3gppnetwork.org"}, home, imsi + "@" + realm},
		{"2-digit MNC is padded", UserIdentity{"234150999999999", ""}, home2, "234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org"},
		{"2-digit MNC configured padded", UserIdentity{"234150999999999", ""}, home2padded, "234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org"},
		{"no realm, other network's user", UserIdentity{"234150999999999", ""}, home, "234150999999999"},
		{"IMSI unknown", UserIdentity{"", "2abcDEF@" + realm}, home, ""},
		{"IMSI not digits", UserIdentity{"abcdefgh", "0" + imsi + "@" + realm}, home, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := permanentUserName(tt.user, tt.epdg); got != tt.want {
				t.Errorf("permanentUserName() = %q, want %q", got, tt.want)
			}
		})
	}
}

// IMSI unknown: the STR is still sent, without User-Name.
func TestTerminateSessionWithoutIMSISendsNoUserName(t *testing.T) {
	req, err := exchangeSTR(t, func(ctx context.Context, c *Client) error {
		return c.TerminateSession(ctx, "session-123", UserIdentity{NAI: "2abcDEF@nai.epc.mnc435.mcc311.3gppnetwork.org"})
	}, diameter.Uint32AVP(diameter.AVPResultCode, 0, diameterSuccess))
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	for _, a := range req.AVPs {
		if a.Code == diameter.AVPUserName && a.VendorID == 0 {
			t.Error("STR has a User-Name AVP, want none")
		}
	}
}
