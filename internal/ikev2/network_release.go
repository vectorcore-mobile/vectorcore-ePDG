package ikev2

// Network-initiated release of the SWu tunnel.
//
// Based on itskimffs/vectorcore-ePDG commit 2ebeabc ("IKE SA Delete to the UE
// when the PGW releases the PDN connection"). Differences from that commit:
//   - the handover case (Delete Bearer with "Access changed from Non-3GPP to
//     3GPP") is released at once as well, instead of waiting for the UE or DPD;
//   - the IKE Delete is never sent under the Message ID of a request of ours
//     that is still outstanding (see sendNetworkIKEDelete).

import (
	"errors"
	"os"

	"github.com/free5gc/ike/message"

	"vectorcore-epdg/internal/xfrm"
)

// ReleaseSessionByNetwork tears down the IKE SA of a PDN connection the PGW
// has already released (Delete Session Request, or Delete Bearer Request for
// the default bearer). TS 24.302 §7.4.3.1: the ePDG releases the tunnel with
// an INFORMATIONAL request carrying a Delete payload for the IKE SA; its
// response is not waited for. The CHILD SA's XFRM states and policies are
// removed here.
//
// GTP-U, S2b and SWm are the caller's: no Delete Session Request goes back to
// the PGW and no STR is sent here. The caller must call this before it clears
// the session's S2B context, because the XFRM policy selectors are rebuilt
// from its PAA.
// Reports whether an IKE SA was found for the session.
func (s *Server) ReleaseSessionByNetwork(sessionID, reason string) bool {
	if sessionID == "" {
		return false
	}
	var sa *ikeSA
	s.mu.RLock()
	for _, cand := range s.sas {
		if cand.sessionID == sessionID {
			sa = cand
			break
		}
	}
	s.mu.RUnlock()
	if sa == nil {
		return false
	}

	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.state == ikeStateDeleting || sa.sessionID != sessionID {
		return false
	}
	if sa.state == ikeStateEstablished {
		s.sendNetworkIKEDelete(sa)
	}
	sa.state = ikeStateDeleting

	s.removeXFRMChildSA(sa)
	if sa.pendingESPProp != nil && sa.localIP != nil {
		pending := xfrm.ChildSAParams{
			LocalIP:     sa.localIP,
			RemoteIP:    sa.remoteAddr.IP,
			InboundSPI:  sa.pendingLocalESPSPI,
			OutboundSPI: sa.pendingPeerESPSPI,
			NATT:        sa.natT,
			NATTSrcPort: nattPort,
			NATTDstPort: sa.remoteAddr.Port,
			IfID:        xfrm.IfID,
		}
		if err := xfrm.RemoveChildSAStates(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("network release: remove pending CHILD SA states failed", "err", err, "imsi", sa.imsi)
		}
	}

	s.deleteSA(sa.spiI)
	s.log.Info("IKE SA torn down", "imsi", sa.imsi, "reason", reason, "spi_i", sa.spiI)
	return true
}

// sendNetworkIKEDelete sends the UE an INFORMATIONAL request with a Delete
// payload for the IKE SA (RFC 7296 §1.4.1, §3.11; deleting the IKE SA deletes
// its CHILD SAs). It is sent once and not waited for.
//
// With a request of ours still outstanding (DPD probe or MOBIKE check) the
// window is full (RFC 7296 §2.3): a new Message ID would be dropped, and a
// different message under the outstanding ID would be taken for a
// retransmission by a UE that already answered it. Nothing is sent then; the
// UE learns the SA is gone from the INVALID_IKE_SPI answer to its next
// request.
// Must be called with sa.mu held.
func (s *Server) sendNetworkIKEDelete(sa *ikeSA) {
	if sa.saKey == nil || sa.remoteAddr == nil {
		return
	}
	if sa.reqPacket != nil {
		s.log.Info("IKE Delete to UE not sent: a request of ours is outstanding",
			"imsi", sa.imsi, "outstanding_msg_id", sa.reqMsgID)
		return
	}
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		return
	}
	var payloads message.IKEPayloadContainer
	payloads.BuildDeletePayload(message.TypeIKE, 0, 0, nil)
	plain, err := payloads.Encode()
	if err != nil {
		s.log.Warn("IKE Delete encode failed", "imsi", sa.imsi, "err", err)
		return
	}
	msgID := sa.ourMsgID
	pkt, err := buildEncryptedRequest(sa, message.INFORMATIONAL, msgID, uint8(message.TypeD), plain)
	if err != nil {
		s.log.Warn("IKE Delete build failed", "imsi", sa.imsi, "err", err)
		return
	}
	sa.ourMsgID++
	sa.reqMsgID, sa.reqPacket = msgID, pkt
	s.send(conn, sa.remoteAddr, pkt, marker)
	s.log.Info("IKE Delete sent to UE", "imsi", sa.imsi, "msg_id", msgID, "remote", sa.remoteAddr)
}
