package ikev2

import (
	"testing"

	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/swm/swmtest"
)

// fullTeardown sends the permanent name in the STR. The IMSI comes from the
// IKE SA, or from the session when the IKE SA has none (temporary login name).
func TestFullTeardownSTRUserName(t *testing.T) {
	const imsi = "311435300070599"
	const realm = "nai.epc.mnc435.mcc311.3gppnetwork.org"
	tests := []struct {
		name, saIMSI, sessIMSI, nai, want string
		handover                          bool
		cause                             uint32
	}{
		{"from the IKE SA", imsi, "", "0" + imsi + "@" + realm, imsi + "@" + realm, false, 1},
		{"from the session", "", imsi, "2abcDEF@" + realm, imsi + "@" + realm, false, 1},
		{"handover", imsi, imsi, "0" + imsi + "@" + realm, imsi + "@" + realm, true, 7},
		{"IMSI unknown", "", "", "2abcDEF@" + realm, "", false, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, strs := swmtest.Start(t)
			srv := newLoadTestServer(t)
			srv.SetSWM(client)
			srv.sessions = session.NewManager()
			sess := srv.sessions.GetOrCreate("sess-1")
			sess.Lock()
			sess.IMSI, sess.NAI, sess.HandoverComplete = tt.sessIMSI, tt.nai, tt.handover
			sess.Unlock()
			sa := &ikeSA{spiI: 1, spiR: 2, sessionID: "sess-1", swmSessionID: "swm-1", imsi: tt.saIMSI, nai: tt.nai}
			srv.fullTeardown(sa, "test")
			swmtest.WantSTR(t, strs, "swm-1", tt.want, tt.cause)
		})
	}
}
