// Package swmtest has a fake AAA server for tests of code that uses an SWm
// client.
package swmtest

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/diameter"
	"vectorcore-epdg/internal/swm"
)

// Start returns an SWm client connected to a fake AAA that answers every
// request with 2001, and the STRs the AAA receives.
func Start(t *testing.T) (*swm.Client, <-chan diameter.Message) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	strs := make(chan diameter.Message, 8)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			req, err := diameter.DecodeMessage(conn)
			if err != nil {
				return
			}
			if !req.IsRequest() {
				continue
			}
			if req.CommandCode == diameter.CommandSTR {
				strs <- req
			}
			ans := req
			ans.Flags &^= diameter.FlagRequest
			ans.AVPs = []diameter.AVP{diameter.Uint32AVP(diameter.AVPResultCode, 0, 2001)}
			if _, err := conn.Write(ans.Encode()); err != nil {
				return
			}
		}
	}()

	cfg := *config.Default()
	cfg.SWM.Proto = "tcp"
	cfg.SWM.LocalAddr = "127.0.0.1"
	cfg.SWM.PeerAddr = "127.0.0.1"
	cfg.SWM.PeerPort = ln.Addr().(*net.TCPAddr).Port
	c := swm.NewClient(cfg, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := c.Start(ctx); err != nil {
		t.Fatalf("SWm client start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	return c, strs
}

// WantSTR checks the Session-Id, User-Name and Termination-Cause of the next
// STR.
func WantSTR(t *testing.T, strs <-chan diameter.Message, sessionID, userName string, cause uint32) {
	t.Helper()
	select {
	case m := <-strs:
		if got := diameter.AVPString(m.AVPs, diameter.AVPSessionID, 0); got != sessionID {
			t.Errorf("Session-Id = %q, want %q", got, sessionID)
		}
		if got := diameter.AVPString(m.AVPs, diameter.AVPUserName, 0); got != userName {
			t.Errorf("User-Name = %q, want %q", got, userName)
		}
		if got, _ := diameter.AVPUint32(m.AVPs, diameter.AVPTerminationCause, 0); got != cause {
			t.Errorf("Termination-Cause = %d, want %d", got, cause)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no STR received")
	}
}
