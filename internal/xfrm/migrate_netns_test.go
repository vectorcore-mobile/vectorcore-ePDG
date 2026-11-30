package xfrm

// MigrateChildSA against the real kernel XFRM tables. Each test moves its
// (locked) OS thread into a fresh network namespace first, so it never sees or
// changes the XFRM state of the host it runs on; it is skipped when the
// namespace cannot be created (not root / no CAP_SYS_ADMIN).

import (
	"bytes"
	"net"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

const (
	testInSPI  = 0x1000a
	testOutSPI = 0x2000b
)

// inFreshNetns locks the calling goroutine to its thread and moves the thread
// into a new, empty network namespace. The thread is never unlocked, so the Go
// runtime discards it when the test goroutine ends.
func inFreshNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	ns, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace (needs root): %v", err)
	}
	t.Cleanup(func() { ns.Close() })
}

func migrateTestParams(remote string, port int) ChildSAParams {
	return ChildSAParams{
		LocalIP:      net.ParseIP("192.0.2.1"),
		RemoteIP:     net.ParseIP(remote),
		InboundSPI:   testInSPI,
		OutboundSPI:  testOutSPI,
		EncKeyIn:     bytes.Repeat([]byte{0x11}, 16),
		IntKeyIn:     bytes.Repeat([]byte{0x22}, 32),
		EncKeyOut:    bytes.Repeat([]byte{0x33}, 16),
		IntKeyOut:    bytes.Repeat([]byte{0x44}, 32),
		EncAlgName:   "cbc(aes)",
		IntAlgName:   "hmac(sha256)",
		IntTruncBits: 128,
		NATT:         true,
		NATTSrcPort:  4500,
		NATTDstPort:  port,
		LocalTS:      &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		RemoteTS:     &net.IPNet{IP: net.ParseIP("10.45.0.7").To4(), Mask: net.CIDRMask(32, 32)},
		IfID:         IfID,
	}
}

func kernelStates(t *testing.T) map[int]netlink.XfrmState {
	t.Helper()
	list, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		t.Fatalf("XfrmStateList: %v", err)
	}
	out := make(map[int]netlink.XfrmState)
	for _, st := range list {
		if _, dup := out[st.Spi]; dup {
			t.Fatalf("two states with SPI %#x left in the kernel", st.Spi)
		}
		out[st.Spi] = st
	}
	return out
}

func kernelPolicies(t *testing.T) []netlink.XfrmPolicy {
	t.Helper()
	list, err := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if err != nil {
		t.Fatalf("XfrmPolicyList: %v", err)
	}
	return list
}

// checkMigrated verifies that the kernel holds exactly the CHILD SA of p:
// both states on p's outer addresses and ports, and the three policies with
// templates on those addresses and the UE's reqid.
func checkMigrated(t *testing.T, p ChildSAParams) {
	t.Helper()
	states := kernelStates(t)
	if len(states) != 2 {
		t.Fatalf("%d states in the kernel, want 2", len(states))
	}
	in, out := states[testInSPI], states[testOutSPI]
	if !in.Src.Equal(p.RemoteIP) || !in.Dst.Equal(p.LocalIP) {
		t.Fatalf("inbound state %v -> %v, want %v -> %v", in.Src, in.Dst, p.RemoteIP, p.LocalIP)
	}
	if !out.Src.Equal(p.LocalIP) || !out.Dst.Equal(p.RemoteIP) {
		t.Fatalf("outbound state %v -> %v, want %v -> %v", out.Src, out.Dst, p.LocalIP, p.RemoteIP)
	}
	if in.Encap == nil || in.Encap.SrcPort != p.NATTDstPort || out.Encap == nil || out.Encap.DstPort != p.NATTDstPort {
		t.Fatalf("UDP encapsulation not on the UE's port %d (in %+v, out %+v)", p.NATTDstPort, in.Encap, out.Encap)
	}
	if in.Reqid != reqidFor(p) || out.Reqid != reqidFor(p) {
		t.Fatalf("state reqids %d/%d, want %d", in.Reqid, out.Reqid, reqidFor(p))
	}

	pols := kernelPolicies(t)
	if len(pols) != 3 {
		t.Fatalf("%d policies in the kernel, want 3", len(pols))
	}
	for _, pol := range pols {
		if len(pol.Tmpls) != 1 {
			t.Fatalf("policy dir %v has %d templates", pol.Dir, len(pol.Tmpls))
		}
		tm := pol.Tmpls[0]
		wantSrc, wantDst := p.RemoteIP, p.LocalIP
		if pol.Dir == netlink.XFRM_DIR_OUT {
			wantSrc, wantDst = p.LocalIP, p.RemoteIP
		}
		if !tm.Src.Equal(wantSrc) || !tm.Dst.Equal(wantDst) || tm.Reqid != reqidFor(p) {
			t.Fatalf("policy dir %v template %v -> %v reqid %d, want %v -> %v reqid %d",
				pol.Dir, tm.Src, tm.Dst, tm.Reqid, wantSrc, wantDst, reqidFor(p))
		}
	}
}

// The UE moves to another IP: the states and policy templates follow, the
// sequence numbers carry over, and nothing of the old path is left behind.
func TestMigrateChildSAToNewAddress(t *testing.T) {
	inFreshNetns(t)
	old := migrateTestParams("198.51.100.10", 4500)
	if err := installChildSA(old,
		&netlink.XfrmReplayState{Seq: 500, BitMap: 0xffff},
		&netlink.XfrmReplayState{OSeq: 1000}); err != nil {
		t.Fatalf("install: %v", err)
	}

	moved := migrateTestParams("203.0.113.20", 4500)
	if err := MigrateChildSA(old, moved); err != nil {
		t.Fatalf("MigrateChildSA: %v", err)
	}
	checkMigrated(t, moved)

	states := kernelStates(t)
	if r := states[testInSPI].Replay; r == nil || r.Seq != 500 {
		t.Fatalf("inbound replay state %+v, want Seq 500 carried over", r)
	}
	if r := states[testOutSPI].Replay; r == nil || r.OSeq != 1000+64 {
		t.Fatalf("outbound replay state %+v, want OSeq %d", r, 1000+64)
	}
}

// NAT rebinding: same IP, new port. Both states keep their identity in the
// kernel and are replaced in place with the new encapsulation port.
func TestMigrateChildSAToNewPort(t *testing.T) {
	inFreshNetns(t)
	old := migrateTestParams("198.51.100.10", 4500)
	if err := InstallChildSA(old); err != nil {
		t.Fatalf("install: %v", err)
	}

	moved := migrateTestParams("198.51.100.10", 61000)
	if err := MigrateChildSA(old, moved); err != nil {
		t.Fatalf("MigrateChildSA: %v", err)
	}
	checkMigrated(t, moved)
}

// The kernel may have evicted the old states already; the migration still
// installs the new ones and repoints the policies.
func TestMigrateChildSAWithOldStatesGone(t *testing.T) {
	inFreshNetns(t)
	old := migrateTestParams("198.51.100.10", 4500)
	if err := InstallChildSA(old); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := RemoveChildSAStates(old); err != nil {
		t.Fatalf("remove states: %v", err)
	}

	moved := migrateTestParams("203.0.113.20", 4500)
	if err := MigrateChildSA(old, moved); err != nil {
		t.Fatalf("MigrateChildSA: %v", err)
	}
	checkMigrated(t, moved)
}

// A failed migration leaves the CHILD SA working on the old path. The new
// outbound state cannot be added because a state with its identity already
// exists; the inbound state, already swapped, must be put back.
func TestMigrateChildSAFailureRestoresOldPath(t *testing.T) {
	inFreshNetns(t)
	old := migrateTestParams("198.51.100.10", 4500)
	if err := InstallChildSA(old); err != nil {
		t.Fatalf("install: %v", err)
	}
	moved := migrateTestParams("203.0.113.20", 4500)
	local, remote, _ := resolveXFRMIPs(moved.LocalIP, moved.RemoteIP)
	_, blocker := buildSAs(moved, local, remote)
	if err := netlink.XfrmStateAdd(blocker); err != nil {
		t.Fatalf("add blocking state: %v", err)
	}

	if err := MigrateChildSA(old, moved); err == nil {
		t.Fatal("MigrateChildSA succeeded although the outbound state could not be added")
	}
	if err := netlink.XfrmStateDel(blocker); err != nil {
		t.Fatalf("remove blocking state: %v", err)
	}
	checkMigrated(t, old)
}

// MOBIKE moving the UE out of a NAT and back: the states lose and regain
// their UDP encapsulation with the path, and keep their sequence numbers.
func TestMigrateChildSATogglesUDPEncapsulation(t *testing.T) {
	inFreshNetns(t)
	behindNAT := migrateTestParams("198.51.100.10", 61000)
	if err := InstallChildSA(behindNAT); err != nil {
		t.Fatalf("install: %v", err)
	}

	public := migrateTestParams("203.0.113.20", 4500)
	public.NATT = false
	if err := MigrateChildSA(behindNAT, public); err != nil {
		t.Fatalf("MigrateChildSA (leave NAT): %v", err)
	}
	for spi, st := range kernelStates(t) {
		if st.Encap != nil {
			t.Fatalf("state %#x still UDP-encapsulated after leaving the NAT: %+v", spi, st.Encap)
		}
	}

	backBehindNAT := migrateTestParams("198.51.100.10", 62000)
	if err := MigrateChildSA(public, backBehindNAT); err != nil {
		t.Fatalf("MigrateChildSA (enter NAT): %v", err)
	}
	checkMigrated(t, backBehindNAT)
}
