package ikev2

// INFORMATIONAL exchange handler (RFC 7296 §1.4, §2.24, §3.11).
//
// Handles:
//   - IKE SA delete: UE sends DELETE{IKE} → ePDG tears down XFRM, GTP-U, S2b, session.
//   - CHILD SA delete: UE sends DELETE{ESP, spi=...} → remove those CHILD SAs only.
//   - DPD / liveness: empty INFORMATIONAL from UE → respond with empty INFORMATIONAL.
//   - DPD response: UE responds to our probe → clear pending DPD state.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/swm"
	"vectorcore-epdg/internal/xfrm"

	"github.com/free5gc/ike/message"
)

func (s *Server) handleInformational(conn *net.UDPConn, remote *net.UDPAddr, pkt []byte, hdr *message.IKEHeader) {
	isRequest := hdr.Flags&message.ResponseBitCheck == 0
	// UE responding to our DPD probe: InitiatorBit set (UE is IKE initiator), ResponseBit set.
	isUEResponse := hdr.Flags&message.ResponseBitCheck != 0 && hdr.Flags&message.InitiatorBitCheck != 0

	if !isRequest && !isUEResponse {
		return
	}

	sa := s.lookupSA(hdr.InitiatorSPI)
	if sa == nil {
		s.log.Debug("INFORMATIONAL: unknown SPI", "spi_i", hdr.InitiatorSPI)
		if isRequest {
			s.sendInvalidIKESPI(conn, remote, hdr)
		}
		return
	}

	// The UE answering one of our requests (DPD probe or return routability check).
	if isUEResponse {
		sa.mu.Lock()
		defer sa.mu.Unlock()
		if sa.saKey == nil {
			return
		}
		// Only a response with a valid ICV may open our request window again
		// or count as a sign of life.
		innerType, plain, err := decryptSK(sa.saKey, pkt)
		if err != nil {
			s.log.Warn("INFORMATIONAL: response decrypt failed", "err", err, "msg_id", hdr.MessageID, "remote", remote)
			return
		}
		if sa.reqPacket != nil && hdr.MessageID == sa.reqMsgID {
			sa.reqPacket = nil
		}
		if !sa.dpdSentAt.IsZero() && hdr.MessageID == sa.dpdMsgID {
			sa.lastSeen = time.Now()
			sa.dpdSentAt = time.Time{}
			sa.dpdMsgID = 0
			s.log.Debug("INFORMATIONAL: DPD response received", "imsi", sa.imsi, "msg_id", hdr.MessageID)
		}
		if sa.rrPending && hdr.MessageID == sa.rrMsgID && sa.state == ikeStateEstablished {
			s.handleRRResponse(sa, innerType, plain, remote)
		}
		return
	}

	// From here: handling an inbound request from the UE.
	sa.mu.Lock()
	defer sa.mu.Unlock()

	if sa.state == ikeStateDeleting {
		return
	}

	// Responses go back on the socket the request came in on.
	natt := s.isPort4500(conn)

	innerType, plain, err := decryptSK(sa.saKey, pkt)
	if err != nil {
		s.log.Warn("INFORMATIONAL: decrypt failed", "err", err, "remote", remote)
		return
	}
	// Only a request that passed the integrity check proves the UE is alive
	// (RFC 7296 §2.4); before, any packet with the right SPIs kept the SA up.
	// The outstanding probe itself stays in reqPacket and is resent with its
	// Message ID by the next sendDPDProbe. Credit: itskimffs/vectorcore-ePDG
	// commit e2905ed.
	sa.lastSeen = time.Now()
	if !sa.dpdSentAt.IsZero() {
		sa.dpdSentAt = time.Time{}
		sa.dpdMsgID = 0
	}
	if natt {
		sa.ikeOn4500 = true
	}

	// Parse inner payloads looking for DELETE and MOBIKE notifies.
	var deleteIKE bool
	var deleteESPSPIs []uint32
	hasUpdateSA, incomingCookie2 := parseInfoPayloads(innerType, plain, &deleteIKE, &deleteESPSPIs)

	// MOBIKE UPDATE_SA_ADDRESSES: path migration — sends its own response.
	if hasUpdateSA && sa.mobikeEnabled {
		s.handleUpdateSA(conn, remote, sa, hdr.MessageID, innerType, plain, incomingCookie2, natt)
		return
	}

	// RFC 7296 §2.24: always respond, even to delete.
	// Empty INFORMATIONAL response (NextPayload = 0, no inner payloads).
	if err2 := s.sendEncryptedRaw(conn, remote, sa, message.INFORMATIONAL, hdr.MessageID, 0, nil, natt); err2 != nil {
		s.log.Warn("INFORMATIONAL: send response failed", "err", err2)
	}

	switch {
	case deleteIKE:
		s.log.Info("INFORMATIONAL: UE requested IKE SA delete",
			"imsi", sa.imsi, "spi_i", hdr.InitiatorSPI, "remote", remote)
		sa.state = ikeStateDeleting
		s.fullTeardown(sa, "ike_delete_by_ue")

	case len(deleteESPSPIs) > 0:
		s.log.Info("INFORMATIONAL: UE requested CHILD SA delete",
			"imsi", sa.imsi, "spis", deleteESPSPIs, "remote", remote)
		for _, spi := range deleteESPSPIs {
			switch {
			case sa.espProp != nil && (spi == sa.localESPSPI || spi == sa.peerESPSPI):
				if sa.pendingESPProp != nil {
					// Rekey in progress: remove only the old SA states; policies remain for the new SA.
					oldParams := xfrm.ChildSAParams{
						LocalIP:     sa.localIP,
						RemoteIP:    sa.remoteAddr.IP,
						InboundSPI:  sa.localESPSPI,
						OutboundSPI: sa.peerESPSPI,
						NATT:        sa.natT,
						NATTSrcPort: nattPort,
						NATTDstPort: sa.remoteAddr.Port,
						IfID:        xfrm.IfID,
					}
					if err := xfrm.RemoveChildSAStates(oldParams); err != nil && !errors.Is(err, os.ErrNotExist) {
						s.log.Warn("INFORMATIONAL: remove old CHILD SA states failed", "err", err, "imsi", sa.imsi)
					}
					// Promote the pending SA to current.
					sa.espProp = sa.pendingESPProp
					sa.espPropNum = sa.pendingESPPropNum
					sa.peerESPSPI = sa.pendingPeerESPSPI
					sa.localESPSPI = sa.pendingLocalESPSPI
					sa.nonceI = sa.pendingNonceI
					sa.nonceR = sa.pendingNonceR
					sa.pendingESPProp = nil
					sa.pendingESPPropNum = 0
					sa.pendingPeerESPSPI = 0
					sa.pendingLocalESPSPI = 0
					sa.pendingNonceI = nil
					sa.pendingNonceR = nil
					if s.sessions != nil && sa.sessionID != "" {
						if sess := s.sessions.Get(sa.sessionID); sess != nil {
							sess.Lock()
							sess.ESPInboundSPI = sa.localESPSPI
							sess.ESPOutboundSPI = sa.peerESPSPI
							sess.Unlock()
						}
					}
					s.log.Info("INFORMATIONAL: CHILD SA rekey complete — pending SA promoted",
						"imsi", sa.imsi, "new_inbound_spi", sa.localESPSPI)
				} else {
					// No rekey in progress: full removal (states + policies).
					s.removeXFRMChildSA(sa)
				}

			case sa.pendingESPProp != nil && (spi == sa.pendingLocalESPSPI || spi == sa.pendingPeerESPSPI):
				// UE aborting rekey before completing it — remove the new states, keep the current SA.
				abortParams := xfrm.ChildSAParams{
					LocalIP:     sa.localIP,
					RemoteIP:    sa.remoteAddr.IP,
					InboundSPI:  sa.pendingLocalESPSPI,
					OutboundSPI: sa.pendingPeerESPSPI,
					NATT:        sa.natT,
					NATTSrcPort: nattPort,
					NATTDstPort: sa.remoteAddr.Port,
					IfID:        xfrm.IfID,
				}
				if err := xfrm.RemoveChildSAStates(abortParams); err != nil && !errors.Is(err, os.ErrNotExist) {
					s.log.Warn("INFORMATIONAL: remove pending CHILD SA states failed", "err", err, "imsi", sa.imsi)
				}
				sa.pendingESPProp = nil
				sa.pendingESPPropNum = 0
				sa.pendingPeerESPSPI = 0
				sa.pendingLocalESPSPI = 0
				sa.pendingNonceI = nil
				sa.pendingNonceR = nil
				s.log.Info("INFORMATIONAL: CHILD SA rekey aborted by UE", "imsi", sa.imsi)
			}
		}

	default:
		// DPD / liveness — response already sent above.
		s.log.Debug("INFORMATIONAL: DPD/liveness", "imsi", sa.imsi, "remote", remote)
	}
}

// fullTeardown cleans up everything associated with an IKE SA:
// XFRM SAs/policies, GTP-U session, S2b session, SWm session, session FSM, and IKE SA map entry.
// Must be called with sa.mu held.
func (s *Server) fullTeardown(sa *ikeSA, reason string) {
	s.removeXFRMChildSA(sa)

	// If a CHILD SA rekey was in progress, also remove the pending SA states.
	// (Policies were already removed by removeXFRMChildSA above.)
	if sa.pendingESPProp != nil && sa.localIP != nil {
		pendingParams := xfrm.ChildSAParams{
			LocalIP:     sa.localIP,
			RemoteIP:    sa.remoteAddr.IP,
			InboundSPI:  sa.pendingLocalESPSPI,
			OutboundSPI: sa.pendingPeerESPSPI,
			NATT:        sa.natT,
			NATTSrcPort: nattPort,
			NATTDstPort: sa.remoteAddr.Port,
			IfID:        xfrm.IfID,
		}
		if err := xfrm.RemoveChildSAStates(pendingParams); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("fullTeardown: remove pending CHILD SA states failed", "err", err)
		}
	}

	handoverComplete := false
	swmUser := swm.UserIdentity{IMSI: sa.imsi, NAI: sa.nai}
	if s.sessions != nil && sa.sessionID != "" {
		if sess := s.sessions.Get(sa.sessionID); sess != nil {
			sess.Lock()
			handoverComplete = sess.HandoverComplete
			if swmUser.IMSI == "" {
				swmUser.IMSI = sess.IMSI
			}
			_ = sess.Transition(session.StateCleaningUp)
			hasS2B := sess.S2B != nil
			var s2bCtx session.S2BContext
			if hasS2B {
				s2bCtx = *sess.S2B
			}
			sess.Unlock()

			// gtpuMgr.RemoveSession takes sess and locks internally for its own
			// field accesses — do not hold sess.Lock() across this call.
			if s.gtpuMgr != nil && hasS2B {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				if err := s.gtpuMgr.RemoveSession(ctx, sess); err != nil {
					s.log.Warn("fullTeardown: GTP-U remove failed", "err", err, "session_id", sess.ID)
				}
				cancel()
			}

			if s.s2b != nil && hasS2B && s2bCtx.PGWControlTEID != 0 && s2bCtx.EBI != 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				if err := s.s2b.DeleteSession(ctx,
					s2bCtx.PGWControlIP,
					s2bCtx.PGWControlTEID,
					s2bCtx.LocalControlTEID,
					s2bCtx.LocalUserTEID,
					s2bCtx.EBI,
				); err != nil {
					s.log.Warn("fullTeardown: S2b DeleteSession failed", "err", err, "session_id", sess.ID)
				}
				cancel()
			}

			sess.Lock()
			_ = sess.Transition(session.StateDeleted)
			sess.Unlock()
			s.sessions.Delete(sess.ID)
		}
	}

	if s.swm != nil && sa.swmSessionID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var err error
		if handoverComplete {
			err = s.swm.TerminateSessionHandover(ctx, sa.swmSessionID, swmUser)
		} else {
			err = s.swm.TerminateSession(ctx, sa.swmSessionID, swmUser)
		}
		if err != nil {
			s.log.Warn("fullTeardown: SWm STR failed", "err", err, "imsi", sa.imsi)
		}
		cancel()
	}

	s.deleteSA(sa.spiI)
	s.log.Info("IKE SA torn down", "imsi", sa.imsi, "reason", reason, "spi_i", sa.spiI)
}

// removeXFRMChildSA removes XFRM SA and policy for the CHILD SA, if installed.
// Safe to call multiple times (errors are logged but not fatal).
func (s *Server) removeXFRMChildSA(sa *ikeSA) {
	if sa.espProp == nil || sa.localIP == nil || sa.localESPSPI == 0 {
		return
	}

	var remoteTS *net.IPNet
	// Try to reconstruct the remote TS from the session PAA.
	if s.sessions != nil && sa.sessionID != "" {
		if sess := s.sessions.Get(sa.sessionID); sess != nil {
			sess.RLock()
			var paaStr string
			if sess.S2B != nil {
				paaStr = sess.S2B.PAA
			}
			sess.RUnlock()
			if paa := net.ParseIP(paaStr); paa != nil {
				if paa4 := paa.To4(); paa4 != nil {
					remoteTS = &net.IPNet{IP: paa4, Mask: net.CIDRMask(32, 32)}
				}
			}
		}
	}
	if remoteTS == nil {
		remoteTS = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	}
	_, localTS, _ := net.ParseCIDR("0.0.0.0/0")

	encrName, integName, integTrunc := childAlgNames(sa.espProp)
	encrIn, integIn, encrOut, integOut := deriveChildSAKeys(sa.saKey, sa.nonceI, sa.nonceR,
		sa.espProp.encr.KeyLen(), sa.espProp.integKeyLen())

	params := xfrm.ChildSAParams{
		LocalIP:      sa.localIP,
		RemoteIP:     sa.remoteAddr.IP,
		InboundSPI:   sa.localESPSPI,
		OutboundSPI:  sa.peerESPSPI,
		EncKeyIn:     encrIn,
		IntKeyIn:     integIn,
		EncKeyOut:    encrOut,
		IntKeyOut:    integOut,
		EncAlgName:   encrName,
		IntAlgName:   integName,
		IntTruncBits: integTrunc,
		NATT:         sa.natT,
		NATTSrcPort:  nattPort,
		NATTDstPort:  sa.remoteAddr.Port,
		LocalTS:      localTS,
		RemoteTS:     remoteTS,
		IfID:         xfrm.IfID,
	}
	if err := xfrm.RemoveChildSA(params); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("removeXFRMChildSA: xfrm remove failed", "err", err, "imsi", sa.imsi)
	}
}

// parseInfoPayloads walks the decrypted INFORMATIONAL payload chain.
// Returns hasUpdateSA=true and any COOKIE2 data found alongside MOBIKE notifies.
func parseInfoPayloads(firstType uint8, plain []byte, deleteIKE *bool, deleteESPSPIs *[]uint32) (hasUpdateSA bool, cookie2 []byte) {
	curType := firstType
	off := 0
	for curType != 0 && off < len(plain) {
		if off+4 > len(plain) {
			return
		}
		nextType := plain[off]
		payloadLen := int(binary.BigEndian.Uint16(plain[off+2 : off+4]))
		if payloadLen < 4 || off+payloadLen > len(plain) {
			return
		}
		body := plain[off+4 : off+payloadLen]

		switch message.IkePayloadType(curType) {
		case message.TypeD:
			d := &message.Delete{}
			if err := d.Unmarshal(body); err == nil {
				switch d.ProtocolID {
				case uint8(message.TypeIKE):
					*deleteIKE = true
				case uint8(message.TypeESP):
					*deleteESPSPIs = append(*deleteESPSPIs, d.SPIs...)
				}
			}
		case message.TypeN:
			// Notify payload: [1 ProtoID][1 SPISize][2 Type][SPISize SPI][data]
			if len(body) >= 4 {
				spiSize := int(body[1])
				notifyType := binary.BigEndian.Uint16(body[2:4])
				dataOff := 4 + spiSize
				switch notifyType {
				case message.UPDATE_SA_ADDRESSES:
					hasUpdateSA = true
				case message.COOKIE2:
					if dataOff <= len(body) {
						cookie2 = append([]byte(nil), body[dataOff:]...)
					}
				}
			}
		}

		off += payloadLen
		curType = nextType
	}
	return
}

// Return routability check timing (RFC 4555 §3.7).
const (
	rrRetransmit = 2 * time.Second
	rrMaxTries   = 3
)

// notifyData returns the notification data of the first Notify payload of
// the given type in a decrypted payload chain.
func notifyData(firstType uint8, plain []byte, want uint16) ([]byte, bool) {
	all := notifyDataAll(firstType, plain, want)
	if len(all) == 0 {
		return nil, false
	}
	return all[0], true
}

// noNatsMatch compares the addresses and ports carried in NO_NATS_ALLOWED
// (RFC 4555 §4.2.6: source IP, destination IP, source port, destination port)
// with the ones this packet was actually received with.
func noNatsMatch(data []byte, remote *net.UDPAddr, localIP net.IP, localPort int) bool {
	var ipLen int
	switch len(data) {
	case 12:
		ipLen = 4
	case 36:
		ipLen = 16
	default:
		return false
	}
	src := net.IP(data[:ipLen])
	dst := net.IP(data[ipLen : 2*ipLen])
	srcPort := int(binary.BigEndian.Uint16(data[2*ipLen:]))
	dstPort := int(binary.BigEndian.Uint16(data[2*ipLen+2:]))
	return src.Equal(remote.IP) && srcPort == remote.Port && dst.Equal(localIP) && dstPort == localPort
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.IP.Equal(b.IP) && a.Port == b.Port
}

// handleUpdateSA processes a MOBIKE UPDATE_SA_ADDRESSES request (RFC 4555 §3.5).
// The request is answered right away; the IPsec SAs follow once the return
// routability check of the announced address has completed (§3.7).
// Must be called with sa.mu held.
func (s *Server) handleUpdateSA(conn *net.UDPConn, remote *net.UDPAddr, sa *ikeSA, msgID uint32, innerType uint8, plain, incomingCookie2 []byte, natt bool) {
	if sa.espProp == nil || sa.localIP == nil {
		_ = s.sendEncryptedRaw(conn, remote, sa, message.INFORMATIONAL, msgID, 0, nil, natt)
		return
	}
	localPort := 0
	if lu, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = lu.Port
	}

	var inner message.IKEPayloadContainer
	reject := func(notify uint16, why string) {
		inner.BuildNotification(message.TypeNone, notify, nil, nil)
		if len(incomingCookie2) > 0 {
			inner.BuildNotification(message.TypeNone, message.COOKIE2, nil, incomingCookie2)
		}
		if err := s.sendEncryptedResponse(conn, remote, sa, message.INFORMATIONAL, msgID, inner, natt); err != nil {
			s.log.Warn("MOBIKE: send response failed", "err", err)
		}
		s.log.Warn("MOBIKE: UPDATE_SA_ADDRESSES refused", "reason", why, "imsi", sa.imsi, "addr", remote)
	}

	// §3.9: the UE forbids NATs on the path; any address or port rewritten on
	// the way means one is there.
	if noNats, ok := notifyData(innerType, plain, message.NO_NATS_ALLOWED); ok && !noNatsMatch(noNats, remote, sa.localIP, localPort) {
		reject(message.UNEXPECTED_NAT_DETECTED, "NO_NATS_ALLOWED and the addresses were rewritten")
		return
	}
	// Local policy: the kernel SAs cannot change address family in place.
	if (sa.remoteAddr.IP.To4() == nil) != (remote.IP.To4() == nil) {
		reject(message.UNACCEPTABLE_ADDRESSES, "address family change")
		return
	}

	// §3.5: NAT detection payloads in the request tell whether ESP on the new
	// path needs UDP encapsulation; without them it stays as it is.
	nat := sa.natT
	if found, ok := natOnPath(innerType, plain, sa.spiI, sa.spiR, remote, sa.localIP, localPort); ok {
		nat = found
	}

	// Normal response: NAT detection for the new path, COOKIE2 copied as-is.
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_SOURCE_IP, nil,
		natHash(sa.spiI, sa.spiR, sa.localIP, uint16(localPort)))
	inner.BuildNotification(message.TypeNone, message.NAT_DETECTION_DESTINATION_IP, nil,
		natHash(sa.spiI, sa.spiR, remote.IP, uint16(remote.Port)))
	if len(incomingCookie2) > 0 {
		inner.BuildNotification(message.TypeNone, message.COOKIE2, nil, incomingCookie2)
	}
	if err := s.sendEncryptedResponse(conn, remote, sa, message.INFORMATIONAL, msgID, inner, natt); err != nil {
		s.log.Warn("MOBIKE: send response failed", "err", err)
	}

	if sa.rrPending {
		// The address changed again while a check is in flight. The outstanding
		// request is retransmitted to the latest address; its answer no longer
		// tells which address works (§3.7), which handleRRResponse accounts for.
		sa.rrAddr = remote
		sa.rrNATT = nat
		sa.rrMultiAddr = true
		sa.rrTries = 0
		s.send(conn, remote, sa.rrPacket, natt)
		s.log.Info("MOBIKE: address changed during return routability check", "imsi", sa.imsi, "new_addr", remote)
		return
	}
	if sameUDPAddr(sa.remoteAddr, remote) {
		s.log.Info("MOBIKE: UPDATE_SA_ADDRESSES for the current path", "imsi", sa.imsi, "addr", remote)
		return
	}
	s.startRRCheck(sa, remote, nat)
}

// natOnPath evaluates the NAT detection payloads of a request (RFC 7296
// §2.23): a NAT is on the path when the UE's source hash does not match the
// address and port the packet came from, or its destination hash does not
// match ours. ok is false when the request carries neither payload.
func natOnPath(innerType uint8, plain []byte, spiI, spiR uint64, remote *net.UDPAddr, localIP net.IP, localPort int) (nat, ok bool) {
	src := notifyDataAll(innerType, plain, message.NAT_DETECTION_SOURCE_IP)
	dst := notifyDataAll(innerType, plain, message.NAT_DETECTION_DESTINATION_IP)
	return natFromHashes(src, dst, spiI, spiR, remote, localIP, localPort)
}

// notifyDataAll returns the notification data of every Notify payload of the
// given type in a decrypted payload chain, in order.
func notifyDataAll(firstType uint8, plain []byte, want uint16) [][]byte {
	var out [][]byte
	curType := firstType
	off := 0
	for curType != 0 && off+4 <= len(plain) {
		nextType := plain[off]
		payloadLen := int(binary.BigEndian.Uint16(plain[off+2 : off+4]))
		if payloadLen < 4 || off+payloadLen > len(plain) {
			break
		}
		body := plain[off+4 : off+payloadLen]
		if message.IkePayloadType(curType) == message.TypeN && len(body) >= 4 {
			dataOff := 4 + int(body[1])
			if binary.BigEndian.Uint16(body[2:4]) == want && dataOff <= len(body) {
				out = append(out, append([]byte(nil), body[dataOff:]...))
			}
		}
		off += payloadLen
		curType = nextType
	}
	return out
}

// startRRCheck sends our own INFORMATIONAL request with a fresh COOKIE2 to addr.
// nat tells whether a NAT is on the path to addr, for the move of the SAs.
// Must be called with sa.mu held.
func (s *Server) startRRCheck(sa *ikeSA, addr *net.UDPAddr, nat bool) {
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		s.log.Error("MOBIKE: no socket for the return routability check", "imsi", sa.imsi, "ike_on_4500", sa.ikeOn4500)
		return
	}
	if sa.reqPacket != nil {
		// An earlier request of ours is still unanswered, typically a DPD probe
		// that went to the old path after it died. The UE accepts no new
		// message ID before it (RFC 7296 §2.3), so a COOKIE2 request sent now
		// would be dropped. Resend that request unchanged to the new address;
		// the COOKIE2 request follows once it is answered.
		sa.rrPending = true
		sa.rrWaitPrev = true
		sa.rrAddr = addr
		sa.rrCookie = nil
		sa.rrMsgID = sa.reqMsgID
		sa.rrPacket = sa.reqPacket
		sa.rrTries = 0
		sa.rrMultiAddr = false
		sa.rrNATT = nat
		sa.rrStarted = time.Now()
		msgID := sa.rrMsgID
		s.send(conn, addr, sa.rrPacket, marker)
		s.log.Info("MOBIKE: earlier request unanswered, resending it to the new address before the return routability check",
			"imsi", sa.imsi, "new_addr", addr, "msg_id", msgID)
		time.AfterFunc(rrRetransmit, func() { s.rrTimerFired(sa, msgID) })
		return
	}

	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		s.log.Error("MOBIKE: cookie2 gen failed", "err", err)
		return
	}
	var inner message.IKEPayloadContainer
	inner.BuildNotification(message.TypeNone, message.COOKIE2, nil, cookie)
	plain, err := inner.Encode()
	if err != nil {
		s.log.Error("MOBIKE: encode COOKIE2 request failed", "err", err)
		return
	}
	msgID := sa.ourMsgID
	pkt, err := buildEncryptedRequest(sa, message.INFORMATIONAL, msgID, uint8(inner[0].Type()), plain)
	if err != nil {
		s.log.Error("MOBIKE: build COOKIE2 request failed", "err", err)
		return
	}
	sa.ourMsgID++
	sa.reqMsgID, sa.reqPacket = msgID, pkt

	sa.rrPending = true
	sa.rrAddr = addr
	sa.rrCookie = cookie
	sa.rrMsgID = msgID
	sa.rrPacket = pkt
	sa.rrTries = 0
	sa.rrMultiAddr = false
	sa.rrNATT = nat
	sa.rrStarted = time.Now()

	s.send(conn, addr, pkt, marker)
	s.log.Info("MOBIKE: return routability check started", "imsi", sa.imsi, "new_addr", addr, "msg_id", msgID)
	time.AfterFunc(rrRetransmit, func() { s.rrTimerFired(sa, msgID) })
}

func (sa *ikeSA) clearRR() {
	sa.rrPending = false
	sa.rrAddr = nil
	sa.rrCookie = nil
	sa.rrPacket = nil
	sa.rrTries = 0
	sa.rrMultiAddr = false
	sa.rrWaitPrev = false
	sa.rrNATT = false
}

// rrTimerFired retransmits the COOKIE2 request or gives the move up.
func (s *Server) rrTimerFired(sa *ikeSA, msgID uint32) {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if !sa.rrPending || sa.rrMsgID != msgID || sa.state != ikeStateEstablished {
		return
	}
	sa.rrTries++
	if sa.rrTries >= rrMaxTries {
		s.log.Warn("MOBIKE: return routability check failed, SAs stay on the old address",
			"imsi", sa.imsi, "claimed_addr", sa.rrAddr, "current_addr", sa.remoteAddr)
		sa.clearRR()
		return
	}
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		return
	}
	s.send(conn, sa.rrAddr, sa.rrPacket, marker)
	time.AfterFunc(rrRetransmit, func() { s.rrTimerFired(sa, msgID) })
}

// handleRRResponse processes the UE's answer (already decrypted and verified)
// to our COOKIE2 request, or to the earlier request resent ahead of it.
// Must be called with sa.mu held.
func (s *Server) handleRRResponse(sa *ikeSA, innerType uint8, plain []byte, from *net.UDPAddr) {
	if sa.rrWaitPrev {
		// The earlier request is answered, the window is open: the COOKIE2
		// request can go out now. Its answer, not this one, proves the address.
		addr, nat, started := sa.rrAddr, sa.rrNATT, sa.rrStarted
		sa.lastSeen = time.Now()
		sa.clearRR()
		if sameUDPAddr(sa.remoteAddr, addr) {
			s.log.Info("MOBIKE: UE is back on the current path, nothing to move", "imsi", sa.imsi, "addr", addr)
			return
		}
		s.startRRCheck(sa, addr, nat)
		if sa.rrPending {
			sa.rrStarted = started
		}
		return
	}
	echo, found := notifyData(innerType, plain, message.COOKIE2)
	if !found || !constEqual(echo, sa.rrCookie) {
		// §3.7: "If the values do not match, the IKE_SA MUST be closed."
		s.log.Warn("MOBIKE: COOKIE2 mismatch in return routability response, closing IKE SA",
			"imsi", sa.imsi, "remote", from, "cookie_present", found)
		sa.clearRR()
		sa.state = ikeStateDeleting
		s.fullTeardown(sa, "mobike_rr_mismatch")
		return
	}
	sa.lastSeen = time.Now()
	addr, nat, multi, started := sa.rrAddr, sa.rrNATT, sa.rrMultiAddr, sa.rrStarted
	sa.clearRR()

	if sameUDPAddr(sa.remoteAddr, addr) {
		s.log.Info("MOBIKE: UE is back on the current path, nothing to move", "imsi", sa.imsi, "addr", addr)
		return
	}
	if multi {
		// The request went to several addresses, so this answer does not show
		// which one works: check the latest one with a new request (§3.7).
		s.startRRCheck(sa, addr, nat)
		return
	}

	oldAddr := sa.remoteAddr
	if err := s.migrateMobikeXFRM(sa, addr, nat); err != nil {
		s.log.Error("MOBIKE: XFRM migration failed", "err", err, "imsi", sa.imsi, "new_addr", addr)
		return
	}
	if nat != sa.natT {
		// §3.5: NAT traversal follows the NAT detection of the new path.
		s.log.Info("MOBIKE: UDP encapsulation of ESP changed with the path", "imsi", sa.imsi, "nat", nat, "new_addr", addr)
	}
	sa.natT = nat
	sa.remoteAddr = addr
	if s.sessions != nil && sa.sessionID != "" {
		if sess := s.sessions.Get(sa.sessionID); sess != nil {
			sess.Lock()
			sess.OuterIP = addr.String()
			sess.Unlock()
		}
	}
	s.log.Info("MOBIKE: path migrated", "imsi", sa.imsi, "old_addr", oldAddr, "new_addr", addr,
		"rr_check_ms", time.Since(started).Milliseconds())
}

// migrateMobikeXFRM replaces the XFRM CHILD SA outer endpoints, with ESP
// UDP-encapsulated on the new path when nat is set.
// Must be called with sa.mu held.
func (s *Server) migrateMobikeXFRM(sa *ikeSA, newRemote *net.UDPAddr, nat bool) error {
	var remoteTS *net.IPNet
	if s.sessions != nil && sa.sessionID != "" {
		if sess := s.sessions.Get(sa.sessionID); sess != nil {
			sess.RLock()
			var paaStr string
			if sess.S2B != nil {
				paaStr = sess.S2B.PAA
			}
			sess.RUnlock()
			if paa := net.ParseIP(paaStr); paa != nil {
				if paa4 := paa.To4(); paa4 != nil {
					remoteTS = &net.IPNet{IP: paa4, Mask: net.CIDRMask(32, 32)}
				}
			}
		}
	}
	if remoteTS == nil {
		remoteTS = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	}
	_, localTS, _ := net.ParseCIDR("0.0.0.0/0")

	encrName, integName, integTrunc := childAlgNames(sa.espProp)
	encrIn, integIn, encrOut, integOut := deriveChildSAKeys(sa.saKey, sa.nonceI, sa.nonceR,
		sa.espProp.encr.KeyLen(), sa.espProp.integKeyLen())

	base := xfrm.ChildSAParams{
		LocalIP:      sa.localIP,
		InboundSPI:   sa.localESPSPI,
		OutboundSPI:  sa.peerESPSPI,
		EncKeyIn:     encrIn,
		IntKeyIn:     integIn,
		EncKeyOut:    encrOut,
		IntKeyOut:    integOut,
		EncAlgName:   encrName,
		IntAlgName:   integName,
		IntTruncBits: integTrunc,
		NATT:         sa.natT,
		NATTSrcPort:  nattPort,
		LocalTS:      localTS,
		RemoteTS:     remoteTS,
		IfID:         xfrm.IfID,
	}

	oldParams := base
	oldParams.RemoteIP = sa.remoteAddr.IP
	oldParams.NATTDstPort = sa.remoteAddr.Port

	if (sa.remoteAddr.IP.To4() == nil) != (newRemote.IP.To4() == nil) {
		// MOBIKE path migration across address families (v4<->v6) would require
		// tearing down and re-keying the XFRM SA under a different family, not
		// just patching endpoints — explicitly unsupported, reject rather than
		// silently corrupt the SA.
		return fmt.Errorf("mobike: cross-family migration unsupported (old=%v new=%v)", sa.remoteAddr.IP, newRemote.IP)
	}

	newParams := base
	newParams.RemoteIP = newRemote.IP
	newParams.NATTDstPort = newRemote.Port
	newParams.NATT = nat

	return xfrm.MigrateChildSA(oldParams, newParams)
}

// reaperLoop periodically checks all established IKE SAs for liveness.
// For SAs idle longer than DPDDelay it sends a DPD probe; for SAs that have not
// responded to a probe within DPDTimeout it calls fullTeardown.
func (s *Server) reaperLoop() {
	if s.fullCfg == nil || !s.fullCfg.IKEv2.DPDEnabled {
		return
	}
	delay := time.Duration(s.fullCfg.IKEv2.DPDDelay) * time.Second
	timeout := time.Duration(s.fullCfg.IKEv2.DPDTimeout) * time.Second
	if delay <= 0 {
		delay = 30 * time.Second
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}

	// Scan at 1/3 the probe delay so we catch timeouts promptly, min 10s.
	tick := delay / 3
	if tick < 10*time.Second {
		tick = 10 * time.Second
	}

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}

		// Snapshot SPIs under the read lock so we don't hold it during teardown.
		s.mu.RLock()
		spis := make([]uint64, 0, len(s.sas))
		for spiI := range s.sas {
			spis = append(spis, spiI)
		}
		s.mu.RUnlock()

		for _, spiI := range spis {
			sa := s.lookupSA(spiI)
			if sa == nil {
				continue
			}
			sa.mu.Lock()
			if sa.state != ikeStateEstablished {
				sa.mu.Unlock()
				continue
			}
			if sa.rrPending {
				// One request of ours at a time: the COOKIE2 request is outstanding.
				sa.mu.Unlock()
				continue
			}
			if sa.dpdSentAt.IsZero() {
				// No probe pending — check if we should send one.
				if time.Since(sa.lastSeen) > delay {
					s.sendDPDProbe(sa)
				}
			} else {
				// Probe is outstanding — check if it has timed out.
				if time.Since(sa.dpdSentAt) > timeout {
					s.log.Info("DPD timeout: tearing down IKE SA",
						"imsi", sa.imsi, "spi_i", spiI, "msg_id", sa.dpdMsgID,
						"probe_sent_ago", time.Since(sa.dpdSentAt).Round(time.Second))
					sa.state = ikeStateDeleting
					s.fullTeardown(sa, "dpd_timeout")
				} else if time.Since(sa.dpdLastTx) >= tick {
					// RFC 7296 §2.1: retransmit an unanswered request, unchanged,
					// until the timeout. Before, the probe went out once, so a
					// single lost packet tore down a UE without its own liveness
					// checks. Credit: itskimffs/vectorcore-ePDG commit e2905ed.
					s.retransmitDPDProbe(sa)
				}
			}
			sa.mu.Unlock()
		}
	}
}

// halfOpenReaperLoop expires unauthenticated IKE SAs (IKE_SA_INIT completed,
// IKE_AUTH not yet completed) that have outlived HalfOpenSATimeout. This runs
// unconditionally, independent of DPDEnabled: DPD is a liveness feature for
// established SAs, whereas this is a resource-exhaustion control — an
// operator disabling DPD shouldn't also lose half-open SA expiry.
func (s *Server) halfOpenReaperLoop() {
	timeout := s.halfOpenSATimeout()
	tick := timeout / 3
	if tick < time.Second {
		tick = time.Second
	}

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}

		s.mu.RLock()
		spis := make([]uint64, 0, len(s.sas))
		for spiI := range s.sas {
			spis = append(spis, spiI)
		}
		s.mu.RUnlock()

		expired := 0
		for _, spiI := range spis {
			sa := s.lookupSA(spiI)
			if sa == nil {
				continue
			}
			// Check the timeout and transition to ikeStateDeleting atomically
			// with respect to sa.mu: holding the lock across fullTeardown (same
			// pattern as the DPD path in reaperLoop below) closes the race where
			// authentication completes concurrently with expiry. Once the state
			// flips to ikeStateDeleting inside this critical section, handleIKEAuth's
			// `sa.state != ikeStateAuth` guard rejects any in-flight IKE_AUTH for
			// this SA; conversely, if IKE_AUTH already promoted the SA to
			// ikeStateEstablished before we got the lock, shouldExpire is false and
			// we leave it alone.
			sa.mu.Lock()
			if sa.state == ikeStateAuth && time.Since(sa.createdAt) > timeout {
				sa.state = ikeStateDeleting
				s.fullTeardown(sa, "half_open_timeout")
				expired++
			}
			sa.mu.Unlock()
		}
		if expired > 0 {
			s.log.Info("IKEv2: expired half-open IKE SAs", "count", expired, "timeout", timeout)
		}
	}
}

// sendDPDProbe sends an empty INFORMATIONAL request to the UE as a liveness probe.
// Must be called with sa.mu held. sa.state must be ikeStateEstablished.
func (s *Server) sendDPDProbe(sa *ikeSA) {
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		return
	}

	if sa.reqPacket != nil {
		// Our previous request was never answered (its response may have been
		// lost, or a UE request cleared the probe state before it came): the
		// UE accepts no new message ID before it (RFC 7296 §2.3), so the probe
		// is that request again.
		s.send(conn, sa.remoteAddr, sa.reqPacket, marker)
		sa.dpdMsgID = sa.reqMsgID
		sa.dpdSentAt = time.Now()
		sa.dpdLastTx = sa.dpdSentAt
		s.log.Debug("DPD probe sent (earlier request retransmitted)", "imsi", sa.imsi, "msg_id", sa.reqMsgID)
		return
	}

	msgID := sa.ourMsgID
	pkt, err := buildEncryptedRequest(sa, message.INFORMATIONAL, msgID, 0, nil)
	if err != nil {
		s.log.Warn("DPD probe build failed", "imsi", sa.imsi, "err", err)
		return
	}
	sa.ourMsgID++
	sa.reqMsgID, sa.reqPacket = msgID, pkt
	s.send(conn, sa.remoteAddr, pkt, marker)

	sa.dpdMsgID = msgID
	sa.dpdSentAt = time.Now()
	sa.dpdLastTx = sa.dpdSentAt
	s.log.Debug("DPD probe sent", "imsi", sa.imsi, "msg_id", msgID)
}

// retransmitDPDProbe resends the outstanding probe exactly as first sent, with
// its Message ID (RFC 7296 §2.1). Based on itskimffs/vectorcore-ePDG commit
// e2905ed. Must be called with sa.mu held.
func (s *Server) retransmitDPDProbe(sa *ikeSA) {
	if sa.reqPacket == nil || sa.reqMsgID != sa.dpdMsgID {
		return
	}
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		return
	}
	s.send(conn, sa.remoteAddr, sa.reqPacket, marker)
	sa.dpdLastTx = time.Now()
	s.log.Debug("DPD probe retransmitted", "imsi", sa.imsi, "msg_id", sa.dpdMsgID,
		"probe_sent_ago", time.Since(sa.dpdSentAt).Round(time.Second))
}

// buildEncryptedRequest encrypts an IKE request initiated by the ePDG (as IKE
// responder): header flags 0x00 — no Initiator bit (the ePDG is the IKE
// responder), no Response bit. The bytes are returned so that the request can
// be retransmitted unchanged.
func buildEncryptedRequest(sa *ikeSA, exchType uint8, msgID uint32, innerNextPayload uint8, plain []byte) ([]byte, error) {
	totalLen, err := encryptedSKMessageLen(sa.saKey, len(plain))
	if err != nil {
		return nil, fmt.Errorf("compute message length: %w", err)
	}
	hdrBytes := buildIKERequestHeaderBytes(sa.spiI, sa.spiR, exchType, msgID, totalLen)
	out, err := encryptSK(sa.saKey, innerNextPayload, plain, hdrBytes)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	return out, nil
}

// sendEncryptedRequest builds an ePDG-initiated request and sends it once.
func (s *Server) sendEncryptedRequest(conn *net.UDPConn, remote *net.UDPAddr, sa *ikeSA, exchType uint8, msgID uint32, innerNextPayload uint8, plain []byte, natt bool) error {
	out, err := buildEncryptedRequest(sa, exchType, msgID, innerNextPayload, plain)
	if err != nil {
		return err
	}
	s.send(conn, remote, out, natt)
	return nil
}
