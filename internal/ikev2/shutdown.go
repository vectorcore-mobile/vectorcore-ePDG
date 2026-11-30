package ikev2

// Release of all sessions when the ePDG stops.
//
// Based on itskimffs/vectorcore-ePDG commit 3ee959f ("Release all sessions on
// shutdown"). Difference from that commit: the IKE Delete is sent with
// sendNetworkIKEDelete, which never reuses the Message ID of a request of ours
// that is still outstanding (RFC 7296 §2.3).

import (
	"sync"
	"sync/atomic"
	"time"
)

// ReleaseAllSessions tears down every IKE SA before the ePDG stops, so the
// PGW, the AAA and the UEs do not keep sessions that no longer exist here.
// For an established SA the UE first gets an INFORMATIONAL request with a
// Delete payload for the IKE SA (RFC 7296 §1.4.1), so it can set up a new
// tunnel at once instead of at its next liveness check. fullTeardown then
// removes the CHILD SA from XFRM, the GTP-U session, the S2b session (Delete
// Session Request) and the SWm session (STR).
//
// The SAs are released in parallel. The call returns when all are done or
// after timeout, whichever comes first, and reports how many were released.
// Must be called while the IKE sockets and the S2b/SWm clients still run.
func (s *Server) ReleaseAllSessions(timeout time.Duration) int {
	s.mu.RLock()
	sas := make([]*ikeSA, 0, len(s.sas))
	for _, sa := range s.sas {
		sas = append(sas, sa)
	}
	s.mu.RUnlock()
	if len(sas) == 0 {
		return 0
	}

	s.log.Info("IKEv2: releasing all sessions before shutdown", "ike_sas", len(sas), "timeout", timeout)
	var (
		wg       sync.WaitGroup
		released atomic.Int64
	)
	for _, sa := range sas {
		wg.Add(1)
		go func(sa *ikeSA) {
			defer wg.Done()
			if s.releaseSAForShutdown(sa) {
				released.Add(1)
			}
		}(sa)
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		s.log.Warn("IKEv2: session release timed out", "ike_sas", len(sas), "timeout", timeout)
	}
	n := int(released.Load())
	s.log.Info("IKEv2: sessions released before shutdown", "released", n, "ike_sas", len(sas))
	return n
}

// releaseSAForShutdown sends the IKE SA Delete to the UE (established SAs
// only) and tears the SA down. It reports false when the SA was already being
// deleted.
func (s *Server) releaseSAForShutdown(sa *ikeSA) bool {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.state == ikeStateDeleting {
		return false
	}
	if sa.state == ikeStateEstablished {
		s.sendNetworkIKEDelete(sa)
	}
	sa.state = ikeStateDeleting
	s.fullTeardown(sa, "epdg_shutdown")
	return true
}
