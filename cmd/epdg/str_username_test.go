package main

import (
	"context"
	"log/slog"
	"testing"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/gtpu"
	"vectorcore-epdg/internal/s2b"
	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/swm/swmtest"
)

const (
	strIMSI = "311435300070599"
	strNAI  = "0311435300070599@nai.epc.mnc435.mcc311.3gppnetwork.org"
	strName = "311435300070599@nai.epc.mnc435.mcc311.3gppnetwork.org"
)

func strTestSession(manager *session.Manager) *session.Session {
	sess := manager.GetOrCreate("sess-1")
	sess.Lock()
	defer sess.Unlock()
	sess.IMSI = strIMSI
	sess.NAI = strNAI
	sess.SWMSessionID = "swm-1"
	sess.State = session.StateActive
	sess.S2B = &session.S2BContext{LocalControlTEID: 7, PGWControlTEID: 8, EBI: 5}
	return sess
}

// Both network-initiated release paths send the permanent name in the STR.
func TestNetworkReleaseSTRUserName(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	for _, tt := range []struct {
		name     string
		handover bool
		cause    uint32
	}{{"logout", false, 1}, {"handover", true, 7}} {
		t.Run("delete session/"+tt.name, func(t *testing.T) {
			client, strs := swmtest.Start(t)
			manager := session.NewManager()
			strTestSession(manager)
			handlePGWDelete(context.Background(), manager, gtpu.NewManager(*config.Default(), log), nil, client, log,
				s2b.DeleteSessionEvent{LocalControlTEID: 7, IsHandover: tt.handover}, nil)
			swmtest.WantSTR(t, strs, "swm-1", strName, tt.cause)
		})
		t.Run("delete bearer/"+tt.name, func(t *testing.T) {
			client, strs := swmtest.Start(t)
			manager := session.NewManager()
			strTestSession(manager)
			handlePGWDeleteBearer(context.Background(), manager, gtpu.NewManager(*config.Default(), log), nil, client, log,
				s2b.DeleteBearerEvent{LocalControlTEID: 7, EBIs: []uint8{5}, IsHandover: tt.handover}, nil)
			swmtest.WantSTR(t, strs, "swm-1", strName, tt.cause)
		})
	}
}
