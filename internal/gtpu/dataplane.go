package gtpu

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/xfrm"
)

const (
	gtpuVersionPT          byte  = 0x30
	gtpuFlagE              byte  = 0x04
	gtpuFlagS              byte  = 0x02
	gtpuFlagPN             byte  = 0x01
	gtpuMsgEchoRequest     uint8 = 1
	gtpuMsgEchoResp        uint8 = 2
	gtpuMsgErrorIndication uint8 = 26
	gtpuMsgTPDU            uint8 = 255

	// TS 29.281 §8.3/§8.4: Error Indication IE types.
	ieTypeTEIDDataI    uint8 = 16  // TV, 4-byte TEID value
	ieTypeGTPUPeerAddr uint8 = 133 // TLV, 4 (IPv4) or 16 (IPv6) byte address

	// errorIndicationMaxPerSecond bounds the rate of Error Indications this
	// node will generate. Each one is an unsolicited UDP reply to whatever
	// source address sent the triggering (and possibly spoofed) G-PDU —
	// without a cap, an attacker rotating fake TEIDs across spoofed sources
	// could use this node as a reflection/amplification primitive (TS
	// 29.281 §7.3.1 notes the UDP Port extension header exists specifically
	// to help mitigate this risk; rate-limiting the response itself is the
	// other half of that mitigation).
	errorIndicationMaxPerSecond = 50

	tcTFTFlagRemoteIP   uint8 = 0x01
	tcTFTFlagProtocol   uint8 = 0x02
	tcTFTFlagLocalPort  uint8 = 0x04
	tcTFTFlagRemotePort uint8 = 0x08

	// rtprotEPDG is the Linux route protocol tag used for all PAA host routes
	// installed by this process. Allows safe flush of stale routes on startup.
	rtprotEPDG = 100
)

type Manager struct {
	cfg config.Config
	log *slog.Logger

	udp *net.UDPConn

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                  sync.RWMutex
	sessionsByID        map[string]*Session
	sessionsByPAA       map[string]*Session
	bearersByLocalTEID  map[uint32]*BearerRef
	bearersByRemoteTEID map[uint32]*BearerRef
	stats               DataplaneStats
	stopOnce            sync.Once
	loopMu              sync.Mutex
	runningLoops        map[string]bool

	pathMu      sync.Mutex
	pathsByPeer map[string]*pathState
	echoSeq     uint16

	eiLimiter errorIndicationLimiter

	bpf *BPFDataplane
	tc  *TCDataplane

	// trafficTotals holds cumulative per-bearer packet/byte counts summed by
	// APN, PDN type and QCI (see metrics.go). Guarded by mu. After
	// itskimffs/vectorcore-ePDG commit 381f1ee.
	trafficTotals map[TrafficKey]*TrafficCounter
}

// errorIndicationLimiter is a fixed-window rate limiter bounding how many
// GTP-U Error Indications this node sends per second. Zero value is ready
// to use (first call starts the window).
type errorIndicationLimiter struct {
	mu          sync.Mutex
	windowStart time.Time
	count       int
}

func (l *errorIndicationLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windowStart.IsZero() || now.Sub(l.windowStart) >= time.Second {
		l.windowStart = now
		l.count = 0
	}
	if l.count >= errorIndicationMaxPerSecond {
		return false
	}
	l.count++
	return true
}

type Session struct {
	ID               string
	IMSI             string
	APN              string
	PAA              net.IP
	LocalGTPUIP      net.IP
	PGWGTPUIP        net.IP
	DefaultEBI       uint8
	Bearers          map[uint8]*Bearer
	PGWControlTEID   uint32
	LocalControlTEID uint32
}

type Bearer struct {
	EBI          uint8
	LocalRXTEID  uint32
	RemoteTXTEID uint32
	PGWGTPUIP    net.IP
	LocalGTPUIP  net.IP
	QoS          BearerQoS
	TFT          *TFT
	Counters     BearerCounters
	State        BearerState
}

type BearerQoS struct {
	QCI uint8
}

type TFT struct {
	Filters []PacketFilter
}

type PacketFilter struct {
	ID             uint8
	Precedence     uint8
	Direction      uint8 // 0x01=uplink, 0x02=downlink, 0x03=bidirectional
	RemoteIPv4     net.IP
	RemoteIPv4Mask net.IPMask
	LocalIPv4      net.IP
	LocalIPv4Mask  net.IPMask
	Protocol       uint8
	HasProtocol    bool
	LocalPortLo    uint16
	LocalPortHi    uint16
	HasLocalPort   bool
	RemotePortLo   uint16
	RemotePortHi   uint16
	HasRemotePort  bool
}

type pathState struct {
	lastSentAt     time.Time
	lastResponseAt time.Time
	missedEchoes   int
	alive          bool
}

type BearerState string

const (
	BearerActive BearerState = "active"
)

type BearerCounters struct {
	UplinkPackets      uint64
	UplinkBytes        uint64
	DownlinkPackets    uint64
	DownlinkBytes      uint64
	LastUplinkPacket   time.Time
	LastDownlinkPacket time.Time
	TFTMatchCount      uint64
}

type BearerRef struct {
	SessionID string
	BearerEBI uint8
}

type DataplaneStats struct {
	DownlinkGTPUIn              uint64
	DownlinkPacketsOut          uint64
	DroppedBadTEID              uint64
	DroppedBadPeer              uint64
	DroppedUnsupported          uint64
	DroppedMalformed            uint64
	ErrorIndicationsSent        uint64
	ErrorIndicationsRateLimited uint64
}

type rollbackState struct {
	m                   *Manager
	sessionID           string
	paa                 net.IP
	bearerStateRemoved  bool
	sessionStateRemoved bool
	ran                 bool
	actions             []func()
}

func NewManager(cfg config.Config, log *slog.Logger) *Manager {
	return &Manager{
		cfg:                 cfg,
		log:                 log,
		sessionsByID:        make(map[string]*Session),
		trafficTotals:       make(map[TrafficKey]*TrafficCounter),
		sessionsByPAA:       make(map[string]*Session),
		bearersByLocalTEID:  make(map[uint32]*BearerRef),
		bearersByRemoteTEID: make(map[uint32]*BearerRef),
		runningLoops:        make(map[string]bool),
		pathsByPeer:         make(map[string]*pathState),
	}
}

func (m *Manager) Start(ctx context.Context) error {
	localIP := net.ParseIP(m.cfg.GTP.LocalGTPU)
	if localIP == nil {
		return fmt.Errorf("invalid local GTP-U IP %q", m.cfg.GTP.LocalGTPU)
	}
	m.log.Info("BPF GTP-U dataplane starting",
		"local_addr", localIP.String(),
		"local_port", m.cfg.GTP.LocalPort,
	)
	bpfDP, err := newBPFDataplane(
		m.cfg.GTP.BPF.XDPInterface,
		localIP,
		m.cfg.GTP.BPF.XDPAttachMode,
		m.cfg.GTP.BPF.MapMaxEntries,
		m.cfg.GTP.ValidateOuterPeer,
	)
	if err != nil {
		return fmt.Errorf("BPF downlink XDP: %w", err)
	}
	m.bpf = bpfDP
	m.log.Info("BPF downlink XDP decap attached",
		"interface", m.cfg.GTP.BPF.XDPInterface,
		"mode", m.cfg.GTP.BPF.XDPAttachMode,
	)

	tc, err := newTCDataplane(
		xfrm.IfName,
		xfrm.IfID,
		m.cfg.GTP.BPF.MapMaxEntries,
	)
	if err != nil {
		return fmt.Errorf("TC-BPF uplink: %w", err)
	}
	m.tc = tc
	m.log.Info("TC-BPF uplink encap attached", "interface", xfrm.IfName)
	m.flushOrphanedRoutes()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP, Port: m.cfg.GTP.LocalPort})
	if err != nil {
		return fmt.Errorf("listen GTP-U UDP control socket %s:%d: %w", localIP.String(), m.cfg.GTP.LocalPort, err)
	}
	m.udp = udp
	m.log.Info("GTP-U UDP control socket listening", "addr", udp.LocalAddr().String())
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	goroutines := 2
	goroutines++ // bpfStatsLoop
	m.wg.Add(goroutines)
	go m.udpReadLoop(runCtx)
	go m.pathEchoLoop(runCtx)
	go m.bpfStatsLoop(runCtx)
	return nil
}

func (m *Manager) Stop() error {
	var errs []error
	m.log.Info("GTP-U dataplane stop requested", "active_sessions", m.activeSessionCount())
	m.stopOnce.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
		if m.udp != nil {
			m.log.Info("GTP-U UDP socket closing", "addr", m.udp.LocalAddr().String())
			errs = append(errs, m.udp.Close())
		}
		if m.bpf != nil {
			errs = append(errs, m.bpf.Close())
			m.bpf = nil
		}
		if m.tc != nil {
			errs = append(errs, m.tc.Close())
			_ = DeleteXfrmIface(xfrm.IfName)
			m.tc = nil
		}
	})
	m.wg.Wait()
	m.log.Info("GTP-U dataplane goroutines stopped")
	m.log.Info("BPF GTP-U dataplane stopped")
	return errors.Join(errs...)
}

func (m *Manager) markLoop(name string, running bool) {
	m.loopMu.Lock()
	defer m.loopMu.Unlock()
	if running {
		m.runningLoops[name] = true
		return
	}
	delete(m.runningLoops, name)
}

func (m *Manager) HasBearer(sessionID string, ebi uint8) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sess := m.sessionsByID[sessionID]
	if sess == nil {
		return false
	}
	return sess.Bearers[ebi] != nil
}

func (m *Manager) AddSession(ctx context.Context, sess *session.Session) error {
	const (
		stepValidateInput        = "validate_input"
		stepInstallDefaultBearer = "install_default_bearer"
		stepFinalizeDatapath     = "finalize_datapath"
	)
	if sess == nil {
		return fmt.Errorf("%s: GTP-U session requires S2b context", stepValidateInput)
	}
	// Read every sess field this function needs up front, under one RLock,
	// into local copies — the rest of the function (BPF/TC installs) does
	// not touch sess again until the final Datapath write, so it never
	// holds sess's lock across syscalls.
	sess.RLock()
	hasS2B := sess.S2B != nil
	var s2bCtx session.S2BContext
	if hasS2B {
		s2bCtx = *sess.S2B
	}
	sessID, imsi, apn := sess.ID, sess.IMSI, sess.APN
	sess.RUnlock()
	if !hasS2B {
		return fmt.Errorf("%s: GTP-U session requires S2b context", stepValidateInput)
	}
	paa := net.ParseIP(s2bCtx.PAA)
	if paa == nil || paa.To4() == nil {
		return fmt.Errorf("%s: GTP-U session requires IPv4 PAA, got %q", stepValidateInput, s2bCtx.PAA)
	}
	pgw := s2bCtx.PGWUserIP.To4()
	if pgw == nil {
		return fmt.Errorf("%s: missing PGW GTP-U IP from S2b Create Session Response", stepValidateInput)
	}
	local := net.ParseIP(m.cfg.GTP.LocalGTPU)
	if local == nil || local.To4() == nil {
		return fmt.Errorf("%s: invalid local GTP-U IP %q", stepValidateInput, m.cfg.GTP.LocalGTPU)
	}
	b := &Bearer{
		EBI:          s2bCtx.EBI,
		LocalRXTEID:  s2bCtx.LocalUserTEID,
		RemoteTXTEID: s2bCtx.PGWUserTEID,
		PGWGTPUIP:    pgw,
		LocalGTPUIP:  local,
		QoS:          BearerQoS{QCI: s2bCtx.QCI},
		State:        BearerActive,
	}
	ds := &Session{
		ID:               sessID,
		IMSI:             imsi,
		APN:              apn,
		PAA:              paa,
		LocalGTPUIP:      local,
		PGWGTPUIP:        pgw,
		DefaultEBI:       s2bCtx.EBI,
		PGWControlTEID:   s2bCtx.PGWControlTEID,
		LocalControlTEID: s2bCtx.LocalControlTEID,
		Bearers:          map[uint8]*Bearer{s2bCtx.EBI: b},
	}
	m.log.Info("GTP-U session add started",
		"session_id", sessID,
		"imsi", imsi,
		"apn", apn,
		"paa", paa.String(),
		"ebi", b.EBI,
		"local_rx_teid", b.LocalRXTEID,
		"remote_tx_teid", b.RemoteTXTEID,
		"pgw_gtpu", pgw.String(),
	)
	rb := newRollbackState(m, sessID, paa)
	committed := false
	fail := func(step string, err error) error {
		m.log.Error("GTP-U session add failed",
			"session_id", sessID,
			"paa", paa.String(),
			"step", step,
			"error", err,
			"rollback_started", true,
		)
		rb.run()
		return fmt.Errorf("%s: %w", step, err)
	}
	defer func() {
		if !committed {
			rb.run()
		}
	}()
	m.log.Info("GTP-U default bearer install started",
		"session_id", sessID,
		"ebi", b.EBI,
		"local_rx_teid", b.LocalRXTEID,
		"remote_tx_teid", b.RemoteTXTEID,
	)
	m.mu.Lock()
	if _, exists := m.bearersByLocalTEID[b.LocalRXTEID]; exists {
		m.mu.Unlock()
		return fail(stepInstallDefaultBearer, fmt.Errorf("local GTP-U RX TEID collision: %d", b.LocalRXTEID))
	}
	m.sessionsByID[ds.ID] = ds
	m.sessionsByPAA[paa.String()] = ds
	m.bearersByLocalTEID[b.LocalRXTEID] = &BearerRef{SessionID: ds.ID, BearerEBI: b.EBI}
	m.bearersByRemoteTEID[b.RemoteTXTEID] = &BearerRef{SessionID: ds.ID, BearerEBI: b.EBI}
	m.mu.Unlock()
	rb.add(func() { rb.removeSessionState(sessID, paa.String()) })
	if m.bpf != nil {
		if err := m.bpf.AddTEID(b.LocalRXTEID, paa, pgw); err != nil {
			return fail(stepInstallDefaultBearer, fmt.Errorf("BPF teid_map: %w", err))
		}
		teid := b.LocalRXTEID
		rb.add(func() { _ = m.bpf.RemoveTEID(teid) })
		if m.tc == nil {
			// TC uplink not active — route PAA via XDP NIC for policy-based XFRM encrypt.
			if err := m.addBPFRoute(paa); err != nil {
				return fail(stepInstallDefaultBearer, fmt.Errorf("BPF PAA route: %w", err))
			}
			rb.add(func() { _ = m.removeBPFRoute(paa) })
		}
	}
	if m.tc != nil {
		s2bIfname := m.cfg.GTP.BPF.XDPInterface
		if s2bIfname == "" {
			return fail(stepInstallDefaultBearer, fmt.Errorf("TC-BPF: xdp_interface must be set for uplink redirect"))
		}
		s2bLink, err := netlink.LinkByName(s2bIfname)
		if err != nil {
			return fail(stepInstallDefaultBearer, fmt.Errorf("TC-BPF: S2b interface %q: %w", s2bIfname, err))
		}
		if err := m.tc.AddUESession(paa, b.RemoteTXTEID, pgw, local, s2bLink.Attrs().Index); err != nil {
			return fail(stepInstallDefaultBearer, fmt.Errorf("TC-BPF ue_session_map: %w", err))
		}
		rb.add(func() { _ = m.tc.RemoveUESession(paa) })
		if err := m.syncTCBPFTFTRulesLocked(ds); err != nil {
			return fail(stepInstallDefaultBearer, fmt.Errorf("TC-BPF tft_rule_map: %w", err))
		}
		// Route PAA via vc-xfrm0: downlink path is XDP decap → kernel → vc-xfrm0 → XFRM encrypt → UE.
		if err := m.addBPFRoute(paa); err != nil {
			return fail(stepInstallDefaultBearer, fmt.Errorf("TC-BPF PAA route: %w", err))
		}
		rb.add(func() { _ = m.removeBPFRoute(paa) })
	}
	sess.Lock()
	sess.Datapath = &session.DatapathContext{
		UEInnerIP:              paa.String(),
		RouteInstalled:         false,
		UplinkRuleInstalled:    true,
		UplinkDefaultInstalled: false,
		BridgeVerified:         true,
		IPsecPAAAligned:        true,
	}
	datapathSet := sess.Datapath != nil
	sess.Unlock()
	if !datapathSet {
		return fail(stepFinalizeDatapath, fmt.Errorf("datapath context not set"))
	}
	committed = true
	m.log.Info("GTP-U default bearer installed",
		"session_id", sessID,
		"imsi", imsi,
		"apn", apn,
		"paa", paa.String(),
		"ebi", b.EBI,
		"local_rx_teid", b.LocalRXTEID,
		"remote_tx_teid", b.RemoteTXTEID,
		"pgw_gtpu", pgw.String(),
	)
	m.log.Info("GTP-U session add complete",
		"session_id", sessID,
		"paa", paa.String(),
		"ebi", b.EBI,
	)
	return nil
}

func (m *Manager) RemoveSession(ctx context.Context, sess *session.Session) error {
	if sess == nil {
		return nil
	}
	var paa net.IP
	m.mu.Lock()
	ds := m.sessionsByID[sess.ID]
	if ds != nil {
		for ebi, b := range ds.Bearers {
			m.accountFinalLocked(ds, b)
			delete(m.bearersByLocalTEID, b.LocalRXTEID)
			delete(m.bearersByRemoteTEID, b.RemoteTXTEID)
			if m.bpf != nil {
				_ = m.bpf.RemoveTEID(b.LocalRXTEID)
				_ = m.bpf.RemoveBearerCounter(b.LocalRXTEID)
			}
			if m.tc != nil {
				_ = m.tc.RemoveBearerCounter(b.RemoteTXTEID)
			}
			m.log.Info("GTP-U bearer removed", "session_id", sess.ID, "ebi", ebi)
		}
		if ds.PAA != nil {
			if m.tc != nil {
				_ = m.tc.RemoveUESession(ds.PAA)
				_ = m.removeBPFRoute(ds.PAA)
			} else if m.bpf != nil {
				_ = m.removeBPFRoute(ds.PAA)
			}
		}
		paa = ds.PAA
		delete(m.sessionsByPAA, ds.PAA.String())
		delete(m.sessionsByID, sess.ID)
	}
	m.mu.Unlock()
	if paa == nil {
		sess.RLock()
		if sess.S2B != nil {
			paa = net.ParseIP(sess.S2B.PAA)
		}
		sess.RUnlock()
	}
	return nil
}

func (m *Manager) AddBearer(_ context.Context, sessionID string, b Bearer) error {
	if b.LocalRXTEID == 0 || b.RemoteTXTEID == 0 || b.EBI == 0 {
		return fmt.Errorf("GTP-U bearer requires EBI and TEIDs")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ds := m.sessionsByID[sessionID]
	if ds == nil {
		return fmt.Errorf("session %q not found for GTP-U bearer", sessionID)
	}
	if _, exists := m.bearersByLocalTEID[b.LocalRXTEID]; exists {
		return fmt.Errorf("local GTP-U RX TEID collision: %d", b.LocalRXTEID)
	}
	b.State = BearerActive
	if b.PGWGTPUIP == nil {
		b.PGWGTPUIP = ds.PGWGTPUIP
	}
	if b.LocalGTPUIP == nil {
		b.LocalGTPUIP = ds.LocalGTPUIP
	}
	ds.Bearers[b.EBI] = &b
	m.bearersByLocalTEID[b.LocalRXTEID] = &BearerRef{SessionID: sessionID, BearerEBI: b.EBI}
	m.bearersByRemoteTEID[b.RemoteTXTEID] = &BearerRef{SessionID: sessionID, BearerEBI: b.EBI}
	if m.bpf != nil {
		if err := m.bpf.AddTEID(b.LocalRXTEID, ds.PAA, b.PGWGTPUIP); err != nil {
			m.log.Warn("BPF teid_map AddTEID failed for dedicated bearer", "teid", b.LocalRXTEID, "error", err)
		}
	}
	if err := m.syncTCBPFTFTRulesLocked(ds); err != nil {
		return err
	}
	storedTFTCount := 0
	if ds.Bearers[b.EBI].TFT != nil {
		storedTFTCount = len(ds.Bearers[b.EBI].TFT.Filters)
	}
	m.log.Info("GTP-U dedicated bearer installed", "session_id", sessionID, "ebi", b.EBI, "local_rx_teid", b.LocalRXTEID, "remote_tx_teid", b.RemoteTXTEID, "qci", b.QoS.QCI, "stored_tft_filters", storedTFTCount)
	return nil
}

func (m *Manager) RemoveBearer(_ context.Context, sessionID string, ebi uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ds := m.sessionsByID[sessionID]
	if ds == nil {
		return nil
	}
	b := ds.Bearers[ebi]
	if b == nil {
		return nil
	}
	m.accountFinalLocked(ds, b)
	delete(m.bearersByLocalTEID, b.LocalRXTEID)
	delete(m.bearersByRemoteTEID, b.RemoteTXTEID)
	if m.bpf != nil {
		_ = m.bpf.RemoveTEID(b.LocalRXTEID)
		_ = m.bpf.RemoveBearerCounter(b.LocalRXTEID)
	}
	if m.tc != nil {
		_ = m.tc.RemoveBearerCounter(b.RemoteTXTEID)
	}
	delete(ds.Bearers, ebi)
	if err := m.syncTCBPFTFTRulesLocked(ds); err != nil {
		return err
	}
	m.log.Info("GTP-U bearer removed", "session_id", sessionID, "ebi", ebi)
	return nil
}

func (m *Manager) Stats() DataplaneStats {
	return DataplaneStats{
		DownlinkGTPUIn:              atomic.LoadUint64(&m.stats.DownlinkGTPUIn),
		DownlinkPacketsOut:          atomic.LoadUint64(&m.stats.DownlinkPacketsOut),
		DroppedBadTEID:              atomic.LoadUint64(&m.stats.DroppedBadTEID),
		DroppedBadPeer:              atomic.LoadUint64(&m.stats.DroppedBadPeer),
		DroppedUnsupported:          atomic.LoadUint64(&m.stats.DroppedUnsupported),
		DroppedMalformed:            atomic.LoadUint64(&m.stats.DroppedMalformed),
		ErrorIndicationsSent:        atomic.LoadUint64(&m.stats.ErrorIndicationsSent),
		ErrorIndicationsRateLimited: atomic.LoadUint64(&m.stats.ErrorIndicationsRateLimited),
	}
}

// SessionSnapshot returns a read-only copy of the GTP-U session state (bearers,
// TEIDs, per-bearer counters) for the given session ID. Used by the admin API;
// never returns the live pointer so callers cannot mutate dataplane state.
func (m *Manager) SessionSnapshot(sessionID string) (Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sess := m.sessionsByID[sessionID]
	if sess == nil {
		return Session{}, false
	}
	out := *sess
	out.Bearers = make(map[uint8]*Bearer, len(sess.Bearers))
	for ebi, b := range sess.Bearers {
		bCopy := *b
		out.Bearers[ebi] = &bCopy
	}
	return out, true
}

// XDPCounters returns the aggregate (summed across CPUs) downlink XDP decap
// counters, keyed by the labels in xdpStatNames. Returns nil if the XDP
// program isn't attached (e.g. dataplane not started).
func (m *Manager) XDPCounters() map[string]uint64 {
	if m.bpf == nil {
		return nil
	}
	return sumPerCPUStats(m.bpf.DownlinkStats(), xdpStatNames)
}

// TCCounters returns the aggregate uplink TC encap counters, keyed by the
// labels in ulStatNames. Returns nil if the TC program isn't attached.
func (m *Manager) TCCounters() map[string]uint64 {
	if m.tc == nil {
		return nil
	}
	return sumPerCPUStats(m.tc.UplinkStats(), ulStatNames)
}

// BPFMapOccupancy returns entry counts for the BPF maps that actually exist
// in this dataplane (teid_map for XDP downlink, ue_session_map for TC uplink).
func (m *Manager) BPFMapOccupancy() map[string]int {
	out := make(map[string]int)
	if m.bpf != nil {
		if n, err := m.bpf.TEIDMapCount(); err == nil {
			out["teid_map_entries"] = n
		}
	}
	if m.tc != nil {
		if n, err := m.tc.UeSessionMapCount(); err == nil {
			out["ue_session_map_entries"] = n
		}
	}
	return out
}

// sumPerCPUStats reads a BPF_MAP_TYPE_PERCPU_ARRAY stats map and sums each
// index across CPUs, labeling the result with names.
func sumPerCPUStats(statsMap *ebpf.Map, names []string) map[string]uint64 {
	out := make(map[string]uint64, len(names))
	for i, name := range names {
		var perCPU []uint64
		if err := statsMap.Lookup(uint32(i), &perCPU); err != nil {
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		out[name] = total
	}
	return out
}

func (m *Manager) udpReadLoop(ctx context.Context) {
	defer m.wg.Done()
	m.markLoop("gtpu_udp_read_loop", true)
	defer m.markLoop("gtpu_udp_read_loop", false)
	buf := make([]byte, 65535)
	for {
		_ = m.udp.SetReadDeadline(time.Now().Add(time.Second))
		n, peer, err := m.udp.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				m.log.Info("GTP-U UDP read loop stopped", "reason", "socket_closed")
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			m.log.Warn("GTP-U UDP read failed", "error", err)
			continue
		}
		m.handleDownlink(buf[:n], peer)
	}
}

func (m *Manager) handleDownlink(pkt []byte, peer *net.UDPAddr) {
	atomic.AddUint64(&m.stats.DownlinkGTPUIn, 1)
	parsed, err := parseGTPU(pkt)
	if err != nil {
		atomic.AddUint64(&m.stats.DroppedMalformed, 1)
		m.log.Debug("GTP-U packet dropped", "reason", "malformed", "peer", peer.String(), "error", err)
		return
	}
	if parsed.MessageType == gtpuMsgEchoRequest {
		m.respondEcho(parsed.Sequence, peer)
		return
	}
	if parsed.MessageType == gtpuMsgEchoResp {
		m.handleEchoResponse(peer)
		return
	}
	if parsed.MessageType == gtpuMsgTPDU {
		// TS 29.281 §7.3.1: a G-PDU for a TEID with no context shall be
		// discarded, and if the TEID is non-zero, an Error Indication
		// returned to the originating peer. Reaching this control-socket
		// fallback at all means XDP found no teid_map entry (or isn't
		// attached) — from this node's perspective there is no context for
		// this TEID either way.
		atomic.AddUint64(&m.stats.DroppedUnsupported, 1)
		m.log.Warn("GTP-U T-PDU reached UDP control socket; XDP downlink datapath should have handled it", "teid", parsed.TEID, "peer", peer.String())
		m.sendErrorIndication(parsed.TEID, peer)
		return
	}
	atomic.AddUint64(&m.stats.DroppedUnsupported, 1)
	m.log.Debug("GTP-U packet dropped", "reason", "unsupported_message", "type", parsed.MessageType, "peer", peer.String())
}

// xdpStatNames maps BPF dl_stats array index to a human-readable label.
// Must match enum xdp_stat in xdp_gtpu_decap.c.
var xdpStatNames = []string{
	"seen",          // 0: IPv4/UDP reached XDP
	"cfg_miss",      // 1: dst IP != local GTP-U IP
	"gtp_port",      // 2: passed UDP/2152 check
	"gtp_tpdu",      // 3: G-PDU message type confirmed
	"teid_miss",     // 4: TEID not in map → XDP_PASS
	"teid_hit",      // 5: TEID found
	"paa_mismatch",  // 6: inner dst != PAA → XDP_DROP
	"paa_match",     // 7: inner dst == PAA
	"adjust_fail",   // 8: remove_gtp_header failed
	"decap_pass",    // 9: XDP_PASS after header strip → kernel routing + XFRM
	"peer_mismatch", // 10: outer src IP != stored PGW addr → XDP_DROP
}

// ulStatNames maps TC ul_stats array index to a human-readable label.
// Must match enum ul_stat in tc_gtpu_encap.c.
var ulStatNames = []string{
	"seen",        // 0: IPv4 packets entering the hook
	"not_ipv4",    // 1: non-IPv4 passed through
	"ue_miss",     // 2: src IP not in ue_session_map
	"adjust_fail", // 3: bpf_skb_adjust_room failed
	"store_fail",  // 4: bpf_skb_store_bytes failed
	"encap_ok",    // 5: successfully encapsulated
	"redir_fail",  // 6: bpf_redirect_neigh returned error
}

// bpfStatsLoop periodically reads the BPF per-CPU stats map and logs the
// aggregate counters so we can see exactly where downlink packets fall off.
func (m *Manager) bpfStatsLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	prev := make(map[string]uint64, len(xdpStatNames))

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			counters := m.XDPCounters()
			args := make([]any, 0, len(counters)*4)
			changed := false
			for _, name := range xdpStatNames {
				total := counters[name]
				delta := total - prev[name]
				prev[name] = total
				args = append(args, name+"_total", total, name+"_delta", delta)
				if delta > 0 {
					changed = true
				}
			}
			if changed {
				m.log.Info("BPF XDP downlink stats (60s)", args...)
			}

			var dl bearerCounterReader
			if m.bpf != nil {
				dl = m.bpf
			}
			var ul bearerCounterReader
			if m.tc != nil {
				ul = m.tc
			}
			m.syncBearerCounters(dl, ul)
		}
	}
}

// bearerCounterReader reads per-TEID packet/byte counters from a BPF map.
// Implemented by *BPFDataplane (dl_bearer_counters) and *TCDataplane
// (ul_bearer_counters); a small interface lets syncBearerCounters be unit
// tested without a live BPF map.
type bearerCounterReader interface {
	BearerCounter(teid uint32) (packets, bytes uint64, ok bool)
}

// syncBearerCounters copies per-bearer packet/byte counters from the BPF
// maps into Bearer.Counters. dl/ul may be nil if the corresponding
// dataplane isn't attached. Last{Uplink,Downlink}Packet is advanced only
// when this tick's packet count is higher than the previous tick's for
// that bearer, giving poll-granularity "last seen" timestamps without any
// CLOCK_MONOTONIC-to-wall-clock conversion in or out of the BPF program.
func (m *Manager) syncBearerCounters(dl, ul bearerCounterReader) {
	if dl == nil && ul == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if dl != nil {
		for teid, ref := range m.bearersByLocalTEID {
			ds := m.sessionsByID[ref.SessionID]
			if ds == nil {
				continue
			}
			b := ds.Bearers[ref.BearerEBI]
			if b == nil {
				continue
			}
			packets, bytes, ok := dl.BearerCounter(teid)
			if !ok {
				continue
			}
			m.accountLocked(ds, b, DirectionDownlink, packets, bytes)
			if packets > b.Counters.DownlinkPackets {
				b.Counters.LastDownlinkPacket = now
			}
			b.Counters.DownlinkPackets = packets
			b.Counters.DownlinkBytes = bytes
		}
	}
	if ul != nil {
		for teid, ref := range m.bearersByRemoteTEID {
			ds := m.sessionsByID[ref.SessionID]
			if ds == nil {
				continue
			}
			b := ds.Bearers[ref.BearerEBI]
			if b == nil {
				continue
			}
			packets, bytes, ok := ul.BearerCounter(teid)
			if !ok {
				continue
			}
			m.accountLocked(ds, b, DirectionUplink, packets, bytes)
			if packets > b.Counters.UplinkPackets {
				b.Counters.LastUplinkPacket = now
			}
			b.Counters.UplinkPackets = packets
			b.Counters.UplinkBytes = bytes
		}
	}
}

// addBPFRoute adds a host route for the UE's PAA to the S2b NIC so that the
// inner IP packet XDP_PASS'd after GTP-U decapsulation is forwarded by the
// kernel and picked up by the XFRM OUT policy (dst=PAA/32) for ESP encryption.
func (m *Manager) addBPFRoute(paa net.IP) error {
	ip4 := paa.To4()
	if ip4 == nil {
		return fmt.Errorf("addBPFRoute: PAA must be IPv4")
	}
	var ifIdx int
	if m.tc != nil {
		ifIdx = m.tc.IfaceIndex()
	} else {
		ifIdx = m.bpf.IfaceIndex()
	}
	route := &netlink.Route{
		LinkIndex: ifIdx,
		Dst:       &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
		Protocol:  rtprotEPDG,
	}
	if err := netlink.RouteAdd(route); err != nil {
		return fmt.Errorf("addBPFRoute %s/32: %w", ip4, err)
	}
	m.log.Info("BPF downlink PAA host route added", "paa", ip4.String())
	return nil
}

// removeBPFRoute removes the host route installed by addBPFRoute.
func (m *Manager) removeBPFRoute(paa net.IP) error {
	if paa == nil {
		return nil
	}
	ip4 := paa.To4()
	if ip4 == nil {
		return nil
	}
	var ifIdx int
	if m.tc != nil {
		ifIdx = m.tc.IfaceIndex()
	} else {
		ifIdx = m.bpf.IfaceIndex()
	}
	route := &netlink.Route{
		LinkIndex: ifIdx,
		Dst:       &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
		Protocol:  rtprotEPDG,
	}
	if err := netlink.RouteDel(route); err != nil {
		m.log.Warn("BPF downlink PAA host route remove failed", "paa", ip4.String(), "error", err)
		return err
	}
	m.log.Info("BPF downlink PAA host route removed", "paa", ip4.String())
	return nil
}

// flushOrphanedRoutes removes any PAA /32 host routes left over from a previous
// run that crashed or was killed before clean shutdown. Routes are identified by
// rtprotEPDG so only ePDG-installed routes are touched.
func (m *Manager) flushOrphanedRoutes() {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Protocol: rtprotEPDG},
		netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		m.log.Warn("startup route flush: list failed", "error", err)
		return
	}
	for _, r := range routes {
		dst := r.Dst
		if err := netlink.RouteDel(&r); err != nil {
			m.log.Warn("startup route flush: delete failed", "dst", dst, "error", err)
		} else {
			m.log.Info("startup route flush: removed stale route", "dst", dst)
		}
	}
}

func (m *Manager) respondEcho(seq uint16, peer *net.UDPAddr) {
	payload := []byte{14, 0, 1, 0}
	resp, err := encodePathMessage(gtpuMsgEchoResp, seq, payload)
	if err != nil {
		m.log.Warn("GTP-U Echo Response encode failed", "error", err)
		return
	}
	if _, err := m.udp.WriteToUDP(resp, peer); err != nil {
		m.log.Warn("GTP-U Echo Response send failed", "peer", peer.String(), "error", err)
	}
}

// sendErrorIndication implements TS 29.281 §7.3.1: when this GTP-U entity
// receives a G-PDU for a TEID with no context, it discards the G-PDU and,
// if the TEID is non-zero, returns a GTP-U Error Indication to peer (the
// source of the triggering G-PDU). The mandatory IEs are Tunnel Endpoint
// Identifier Data I (§8.3, the offending TEID) and GTP-U Peer Address
// (§8.4, this node's own local GTP-U IP — the destination address of the
// G-PDU that triggered this, per §7.3.1's definition of that IE's value).
func (m *Manager) sendErrorIndication(teid uint32, peer *net.UDPAddr) {
	if teid == 0 {
		// §7.3.1: only a non-zero TEID gets an Error Indication.
		return
	}
	if !m.eiLimiter.allow(time.Now()) {
		atomic.AddUint64(&m.stats.ErrorIndicationsRateLimited, 1)
		m.log.Debug("GTP-U Error Indication rate-limited", "teid", teid, "peer", peer.String())
		return
	}
	localIP := net.ParseIP(m.cfg.GTP.LocalGTPU).To4()
	if localIP == nil {
		m.log.Warn("GTP-U Error Indication: invalid local GTP-U IP, cannot build GTP-U Peer Address IE", "local_gtpu", m.cfg.GTP.LocalGTPU)
		return
	}

	payload := make([]byte, 0, 5+3+4)
	payload = append(payload, ieTypeTEIDDataI)
	payload = binary.BigEndian.AppendUint32(payload, teid)
	payload = append(payload, ieTypeGTPUPeerAddr, 0, 4)
	payload = append(payload, localIP...)

	// Sequence Number is present (S flag set, per §4.4.3.4) but explicitly
	// ignored by the receiver for Error Indication (§4.4.3.4) — any value is
	// spec-conformant.
	msg, err := encodePathMessage(gtpuMsgErrorIndication, 0, payload)
	if err != nil {
		m.log.Warn("GTP-U Error Indication encode failed", "error", err)
		return
	}
	if _, err := m.udp.WriteToUDP(msg, peer); err != nil {
		m.log.Warn("GTP-U Error Indication send failed", "teid", teid, "peer", peer.String(), "error", err)
		return
	}
	atomic.AddUint64(&m.stats.ErrorIndicationsSent, 1)
	m.log.Info("GTP-U Error Indication sent", "teid", teid, "peer", peer.String())
}

// ParseTFT parses a raw TFT IE payload per 3GPP TS 24.008 §10.5.6.12.
func ParseTFT(raw []byte) (*TFT, error) {
	if len(raw) < 1 {
		return nil, fmt.Errorf("TFT too short")
	}
	opCode := raw[0] >> 5
	numFilters := int(raw[0] & 0x0f)
	switch opCode {
	case 0x01, 0x03, 0x04:
	case 0x02, 0x05, 0x06:
		return &TFT{}, nil
	default:
		return nil, nil
	}
	tft := &TFT{}
	offset := 1
	for i := 0; i < numFilters; i++ {
		if offset+2 > len(raw) {
			return tft, fmt.Errorf("TFT packet filter %d header truncated", i)
		}
		header := raw[offset]
		direction := (header >> 4) & 0x03
		filterID := header & 0x0f
		precedence := raw[offset+1]
		offset += 2
		if offset >= len(raw) {
			return tft, fmt.Errorf("TFT packet filter %d content length truncated", i)
		}
		contentLen := int(raw[offset])
		offset++
		if offset+contentLen > len(raw) {
			return tft, fmt.Errorf("TFT packet filter %d content truncated", i)
		}
		pf := PacketFilter{ID: filterID, Precedence: precedence, Direction: direction}
		if err := parsePacketFilterContents(&pf, raw[offset:offset+contentLen]); err != nil {
			return tft, fmt.Errorf("TFT packet filter %d: %w", i, err)
		}
		tft.Filters = append(tft.Filters, pf)
		offset += contentLen
	}
	return tft, nil
}

func parsePacketFilterContents(pf *PacketFilter, data []byte) error {
	i := 0
	for i < len(data) {
		comp := data[i]
		i++
		switch comp {
		case 0x10: // IPv4 remote address (4 bytes IP + 4 bytes mask)
			if i+8 > len(data) {
				return fmt.Errorf("IPv4 remote address truncated")
			}
			pf.RemoteIPv4 = net.IPv4(data[i], data[i+1], data[i+2], data[i+3]).To4()
			pf.RemoteIPv4Mask = net.IPMask{data[i+4], data[i+5], data[i+6], data[i+7]}
			i += 8
		case 0x18: // IPv4 local address
			if i+8 > len(data) {
				return fmt.Errorf("IPv4 local address truncated")
			}
			pf.LocalIPv4 = net.IPv4(data[i], data[i+1], data[i+2], data[i+3]).To4()
			pf.LocalIPv4Mask = net.IPMask{data[i+4], data[i+5], data[i+6], data[i+7]}
			i += 8
		case 0x30: // Protocol identifier
			if i >= len(data) {
				return fmt.Errorf("protocol identifier truncated")
			}
			pf.Protocol = data[i]
			pf.HasProtocol = true
			i++
		case 0x40: // Single local port
			if i+2 > len(data) {
				return fmt.Errorf("local port truncated")
			}
			port := binary.BigEndian.Uint16(data[i : i+2])
			pf.LocalPortLo, pf.LocalPortHi = port, port
			pf.HasLocalPort = true
			i += 2
		case 0x41: // Local port range
			if i+4 > len(data) {
				return fmt.Errorf("local port range truncated")
			}
			pf.LocalPortLo = binary.BigEndian.Uint16(data[i : i+2])
			pf.LocalPortHi = binary.BigEndian.Uint16(data[i+2 : i+4])
			pf.HasLocalPort = true
			i += 4
		case 0x50: // Single remote port
			if i+2 > len(data) {
				return fmt.Errorf("remote port truncated")
			}
			port := binary.BigEndian.Uint16(data[i : i+2])
			pf.RemotePortLo, pf.RemotePortHi = port, port
			pf.HasRemotePort = true
			i += 2
		case 0x51: // Remote port range
			if i+4 > len(data) {
				return fmt.Errorf("remote port range truncated")
			}
			pf.RemotePortLo = binary.BigEndian.Uint16(data[i : i+2])
			pf.RemotePortHi = binary.BigEndian.Uint16(data[i+2 : i+4])
			pf.HasRemotePort = true
			i += 4
		case 0x60: // Security parameter index (4 bytes)
			i += 4
		case 0x70: // TOS/traffic class: value byte + mask byte
			i += 2
		case 0x80: // Flow label (IPv6, 3 bytes)
			i += 3
		default:
			return fmt.Errorf("unsupported TFT component type 0x%02x", comp)
		}
	}
	return nil
}

func (m *Manager) syncTCBPFTFTRulesLocked(ds *Session) error {
	if m.tc == nil || ds == nil {
		return nil
	}
	rules := buildTCBPFTFTRules(ds)
	if len(rules) > maxTCBPFTFTRules {
		m.log.Warn("TC-BPF TFT rules truncated", "session_id", ds.ID, "paa", ds.PAA.String(), "rules", len(rules), "max", maxTCBPFTFTRules)
		rules = rules[:maxTCBPFTFTRules]
	}
	if err := m.tc.SetTFTRules(ds.PAA, rules); err != nil {
		return fmt.Errorf("TC-BPF TFT sync for session %q: %w", ds.ID, err)
	}
	m.log.Info("TC-BPF TFT rules synced", "session_id", ds.ID, "paa", ds.PAA.String(), "rules", len(rules))
	return nil
}

func buildTCBPFTFTRules(ds *Session) []TCBPFTFTRule {
	if ds == nil {
		return nil
	}
	rules := make([]TCBPFTFTRule, 0)
	for _, b := range ds.Bearers {
		if b == nil || b.EBI == ds.DefaultEBI || b.TFT == nil {
			continue
		}
		for _, f := range b.TFT.Filters {
			if f.Direction != 0x01 && f.Direction != 0x03 {
				continue
			}
			rule := TCBPFTFTRule{
				TEID:         b.RemoteTXTEID,
				Precedence:   f.Precedence,
				Protocol:     f.Protocol,
				LocalPortLo:  f.LocalPortLo,
				LocalPortHi:  f.LocalPortHi,
				RemotePortLo: f.RemotePortLo,
				RemotePortHi: f.RemotePortHi,
			}
			if ip4 := f.RemoteIPv4.To4(); ip4 != nil && len(f.RemoteIPv4Mask) == net.IPv4len {
				rule.Flags |= tcTFTFlagRemoteIP
				copy(rule.RemoteIP[:], ip4)
				copy(rule.RemoteMask[:], f.RemoteIPv4Mask)
			}
			if f.HasProtocol {
				rule.Flags |= tcTFTFlagProtocol
			}
			if f.HasLocalPort {
				rule.Flags |= tcTFTFlagLocalPort
			}
			if f.HasRemotePort {
				rule.Flags |= tcTFTFlagRemotePort
			}
			rules = append(rules, rule)
		}
	}
	return rules
}

func (m *Manager) UpdateBearer(_ context.Context, sessionID string, ebi, qci uint8, tftRaw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ds := m.sessionsByID[sessionID]
	if ds == nil {
		return fmt.Errorf("session %q not found for bearer update", sessionID)
	}
	b := ds.Bearers[ebi]
	if b == nil {
		return fmt.Errorf("bearer %d not found in session %q", ebi, sessionID)
	}
	if qci != 0 {
		if qci != b.QoS.QCI {
			// Traffic so far belongs to the old QCI in the metrics.
			m.accountFinalLocked(ds, b)
		}
		b.QoS.QCI = qci
	}
	if len(tftRaw) > 0 {
		tft, err := ParseTFT(tftRaw)
		if err != nil {
			m.log.Warn("Update Bearer TFT parse failed", "session_id", sessionID, "ebi", ebi, "error", err)
		} else if tft != nil {
			b.TFT = tft
		}
	}
	filterCount := 0
	if b.TFT != nil {
		filterCount = len(b.TFT.Filters)
	}
	if err := m.syncTCBPFTFTRulesLocked(ds); err != nil {
		return err
	}
	m.log.Info("GTP-U dedicated bearer updated", "session_id", sessionID, "ebi", ebi, "qci", b.QoS.QCI, "tft_filters", filterCount)
	return nil
}

func (m *Manager) pathEchoLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			for _, peer := range m.activePGWPeers() {
				m.sendEchoRequest(peer)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) activePGWPeers() []net.IP {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := make(map[string]bool)
	var peers []net.IP
	for _, ds := range m.sessionsByID {
		if ds.PGWGTPUIP == nil {
			continue
		}
		key := ds.PGWGTPUIP.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		peers = append(peers, append(net.IP(nil), ds.PGWGTPUIP...))
	}
	return peers
}

func (m *Manager) sendEchoRequest(peer net.IP) {
	m.pathMu.Lock()
	seq := m.echoSeq
	m.echoSeq++
	key := peer.String()
	ps := m.pathsByPeer[key]
	if ps == nil {
		ps = &pathState{alive: true}
		m.pathsByPeer[key] = ps
	}
	if !ps.lastSentAt.IsZero() && ps.lastResponseAt.Before(ps.lastSentAt) {
		ps.missedEchoes++
		m.log.Warn("GTP-U path echo missed", "peer", key, "consecutive_missed", ps.missedEchoes)
		if ps.alive && ps.missedEchoes >= 3 {
			ps.alive = false
			m.log.Error("GTP-U path failure detected", "peer", key, "missed_echoes", ps.missedEchoes)
		}
	}
	ps.lastSentAt = time.Now()
	m.pathMu.Unlock()
	pkt, err := encodePathMessage(gtpuMsgEchoRequest, seq, []byte{14, 0, 1, 0})
	if err != nil {
		m.log.Warn("GTP-U path Echo Request encode failed", "peer", peer.String(), "error", err)
		return
	}
	if _, err := m.udp.WriteToUDP(pkt, &net.UDPAddr{IP: peer, Port: config.GTPUPort}); err != nil {
		m.log.Warn("GTP-U path Echo Request send failed", "peer", peer.String(), "error", err)
		return
	}
	m.log.Debug("GTP-U path Echo Request sent", "peer", peer.String(), "seq", seq)
}

func (m *Manager) handleEchoResponse(peer *net.UDPAddr) {
	key := peer.IP.String()
	m.pathMu.Lock()
	defer m.pathMu.Unlock()
	ps := m.pathsByPeer[key]
	if ps == nil {
		ps = &pathState{}
		m.pathsByPeer[key] = ps
	}
	wasAlive := ps.alive
	ps.lastResponseAt = time.Now()
	ps.missedEchoes = 0
	ps.alive = true
	if !wasAlive {
		m.log.Info("GTP-U path recovered", "peer", key)
	}
	m.log.Debug("GTP-U Echo Response received", "peer", key)
}

func newRollbackState(m *Manager, sessionID string, paa net.IP) *rollbackState {
	return &rollbackState{m: m, sessionID: sessionID, paa: paa}
}

func (r *rollbackState) add(fn func()) {
	r.actions = append(r.actions, fn)
}

func (r *rollbackState) run() {
	if r.ran {
		return
	}
	r.ran = true
	for i := len(r.actions) - 1; i >= 0; i-- {
		r.actions[i]()
	}
	paa := ""
	if r.paa != nil {
		paa = r.paa.String()
	}
	r.m.log.Info("GTP-U session add rollback complete",
		"session_id", r.sessionID,
		"paa", paa,
		"removed_bearer_state", r.bearerStateRemoved,
		"removed_session_state", r.sessionStateRemoved,
	)
	r.actions = nil
}

func (r *rollbackState) removeSessionState(sessionID, paa string) {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ds := r.m.sessionsByID[sessionID]
	if ds != nil {
		for _, b := range ds.Bearers {
			delete(r.m.bearersByLocalTEID, b.LocalRXTEID)
			delete(r.m.bearersByRemoteTEID, b.RemoteTXTEID)
			r.bearerStateRemoved = true
		}
		delete(r.m.sessionsByID, sessionID)
		r.sessionStateRemoved = true
	}
	if paa != "" {
		if _, ok := r.m.sessionsByPAA[paa]; ok {
			delete(r.m.sessionsByPAA, paa)
			r.sessionStateRemoved = true
		}
	}
}

func (m *Manager) activeSessionCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessionsByID)
}

// ActiveSessionCount returns the number of GTP-U sessions currently installed.
// Exported for the admin API.
func (m *Manager) ActiveSessionCount() int {
	return m.activeSessionCount()
}

type gtpuPacket struct {
	MessageType uint8
	TEID        uint32
	Sequence    uint16
	Payload     []byte
}

func encodePathMessage(msgType uint8, seq uint16, payload []byte) ([]byte, error) {
	if len(payload)+4 > 0xffff {
		return nil, fmt.Errorf("GTP-U path message too large: %d", len(payload))
	}
	out := make([]byte, 12+len(payload))
	out[0] = gtpuVersionPT | gtpuFlagS
	out[1] = msgType
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(payload)))
	binary.BigEndian.PutUint32(out[4:8], 0)
	binary.BigEndian.PutUint16(out[8:10], seq)
	out[10] = 0
	out[11] = 0
	copy(out[12:], payload)
	return out, nil
}

func parseGTPU(b []byte) (gtpuPacket, error) {
	if len(b) < 8 {
		return gtpuPacket{}, fmt.Errorf("GTP-U packet too short: %d", len(b))
	}
	if b[0]&0xe0 != 0x20 || b[0]&0x10 == 0 {
		return gtpuPacket{}, fmt.Errorf("unsupported GTP-U flags 0x%02x", b[0])
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length > len(b)-8 {
		return gtpuPacket{}, fmt.Errorf("GTP-U length %d exceeds packet payload %d", length, len(b)-8)
	}
	end := 8 + length
	p := gtpuPacket{MessageType: b[1], TEID: binary.BigEndian.Uint32(b[4:8])}
	offset := 8
	if b[0]&(gtpuFlagE|gtpuFlagS|gtpuFlagPN) != 0 {
		if end < 12 {
			return gtpuPacket{}, fmt.Errorf("GTP-U optional header truncated")
		}
		p.Sequence = binary.BigEndian.Uint16(b[8:10])
		nextExt := b[11]
		offset = 12
		for nextExt != 0 {
			if end < offset+1 {
				return gtpuPacket{}, fmt.Errorf("GTP-U extension header truncated")
			}
			extLen := int(b[offset]) * 4
			if extLen == 0 || end < offset+extLen {
				return gtpuPacket{}, fmt.Errorf("GTP-U extension header length invalid")
			}
			nextExt = b[offset+extLen-1]
			offset += extLen
		}
	}
	if offset > end {
		return gtpuPacket{}, fmt.Errorf("GTP-U payload offset invalid")
	}
	p.Payload = append([]byte(nil), b[offset:end]...)
	return p, nil
}

func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, unix.ENOENT) ||
		errors.Is(err, unix.ESRCH) ||
		strings.Contains(msg, "no such process") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "not found")
}

func AllocateTEID() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		teid := binary.BigEndian.Uint32(b[:])
		if teid != 0 {
			return teid, nil
		}
	}
}
