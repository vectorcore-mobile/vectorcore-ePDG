package ikev2

// IKE SA state.

import (
	"net"
	"sync"
	"time"
)

type ikeState int

const (
	ikeStateInit ikeState = iota
	ikeStateAuth
	ikeStateEstablished
	ikeStateDeleting
)

// ikeSA holds per-IKE-SA state from IKE_SA_INIT through lifetime.
type ikeSA struct {
	mu sync.Mutex

	// SPIs
	spiI uint64
	spiR uint64

	// Remote endpoint (may change on NAT-T migration)
	remoteAddr *net.UDPAddr
	// natT: a NAT is on the path (RFC 7296 §2.23), so ESP is UDP-encapsulated
	// on port 4500 (RFC 3948). MOBIKE can turn it on or off when the UE moves.
	natT bool
	// ikeOn4500: IKE messages to and from the UE go over port 4500 with the
	// non-ESP marker. Independent of natT: a MOBIKE UE keeps using port 4500
	// for IKE when it leaves the NAT. Only ever turns on: a UE that has moved
	// to port 4500 stays there (RFC 7296 §2.23).
	ikeOn4500 bool

	// Nonces
	nonceI []byte
	nonceR []byte

	// Negotiated crypto
	proposal *negotiatedProposal
	saKey    *ikeSAKey

	// DH state. dhPriv is opaque: *big.Int for MODP groups, *ecdh.PrivateKey
	// for ECDH groups — only ever passed back into the same dhGroup.
	dhPriv any
	dhPub  []byte // our public value sent in KE response

	// Raw IKE_SA_INIT messages (needed for AUTH payload computation).
	initReqRaw  []byte
	initRespRaw []byte

	state     ikeState
	createdAt time.Time
	lastSeen  time.Time

	// DPD (Dead Peer Detection) state for ePDG-initiated probes.
	ourMsgID  uint32    // counter for INFORMATIONAL requests we send (under mu)
	dpdMsgID  uint32    // message ID of the outstanding probe (0 = none pending)
	dpdSentAt time.Time // when the probe was sent (zero = no probe pending)
	dpdLastTx time.Time // last (re)transmission of the probe

	// Our last request (DPD probe or COOKIE2 check), exactly as sent, while the
	// UE has not answered it (under mu). IKEv2 runs with a window of one
	// (RFC 7296 §2.3): the UE drops a request with the next message ID until it
	// has seen this one, so it is retransmitted instead of a new one being sent.
	reqMsgID  uint32
	reqPacket []byte // nil = no request of ours outstanding

	// IKE_AUTH EAP-AKA round state (under mu).
	eapRound     int    // 0 = first IKE_AUTH not yet seen
	swmSessionID string // Diameter session ID across EAP rounds
	imsi         string
	nai          string
	apn          string
	msk          []byte // set on EAP-AKA success
	eapOnly      bool   // UE sent EAP_ONLY_AUTHENTICATION (RFC 5998): no CERT/signature AUTH in round 1

	// Last IKE_AUTH response sent, exactly as sent (encrypted, without the
	// non-ESP marker), and its message ID (under mu). RFC 7296 §2.1: a
	// retransmitted request must get this response again — not be processed
	// as a new one (an EAP response sent to the AAA twice ends in an EAP
	// failure) and not be dropped (after the final round the SA has left the
	// auth state and the UE would retransmit until it gives up).
	authRespMsgID uint32
	authRespRaw   []byte
	// UE asked for the P-CSCF in the private-use CFG attributes 16389/16390.
	cpWantsPrivatePCSCF4 bool
	cpWantsPrivatePCSCF6 bool

	// MOBIKE (RFC 4555) state (under mu).
	mobikeEnabled bool // negotiated in IKE_AUTH; permits UPDATE_SA_ADDRESSES handling

	// Return routability check in flight (RFC 4555 §3.7): our own INFORMATIONAL
	// request carrying COOKIE2, sent to the address the UE announced. The IPsec
	// SAs move to rrAddr only once the UE echoes the cookie.
	rrPending   bool
	rrAddr      *net.UDPAddr // address under test
	rrCookie    []byte
	rrMsgID     uint32
	rrPacket    []byte // encrypted request, resent as-is on retransmission
	rrTries     int
	rrMultiAddr bool // the same request went to more than one address
	rrWaitPrev  bool // rrPacket is an earlier unanswered request resent to rrAddr; COOKIE2 follows its answer
	rrNATT      bool // NAT on the path to rrAddr: ESP is UDP-encapsulated once the SAs move there
	rrStarted   time.Time

	// VoLTE→VoWiFi handover (3GPP TS 24.302 §8.2.3).
	// Non-nil when UE sent a non-zero INTERNAL_IP4_ADDRESS in CFG_REQUEST,
	// requesting the PGW hand over an existing PDN connection.
	handoverIP net.IP

	// CHILD SA state (populated in first IKE_AUTH, used in final round).
	espProp     *childProposal
	espPropNum  uint8
	peerESPSPI  uint32 // UE's inbound ESP SPI from SAi2
	localESPSPI uint32 // ePDG's inbound ESP SPI for SAr2
	cpWantsIP   bool   // UE requested INTERNAL_IP4_ADDRESS via CFG_REQUEST
	cpWantsIP6  bool   // UE requested INTERNAL_IP6_ADDRESS via CFG_REQUEST
	// Subscribed PDN type of the APN from SWm (TS 29.272 §7.3.62), if the AAA
	// sent one. After itskimffs/vectorcore-ePDG commit 44cfd81.
	subPDNType        uint8
	subPDNTypePresent bool

	// Pending CHILD SA during rekey window (RFC 7296 §2.8): populated after we send
	// our CREATE_CHILD_SA response, cleared when UE sends DELETE for old or new SPI.
	pendingESPProp     *childProposal
	pendingESPPropNum  uint8
	pendingPeerESPSPI  uint32 // peer's inbound SPI for the new CHILD SA
	pendingLocalESPSPI uint32 // our inbound SPI for the new CHILD SA
	pendingNonceI      []byte // initiator nonce from the rekey exchange
	pendingNonceR      []byte // responder nonce from the rekey exchange

	// IDi payload bytes for AUTH computation: [IDType | 0x00 | 0x00 | 0x00 | IDData].
	idiAuthBytes []byte

	sessionID string // key in session.Manager

	// localIP is the ePDG's outer IP used as the XFRM SA endpoint.
	// Derived at IKE_SA_INIT time from routing toward remoteAddr.
	localIP net.IP
}
