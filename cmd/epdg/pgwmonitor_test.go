package main

// PGW restart detection. Tests ported from itskimffs/vectorcore-ePDG commit
// f2d09bf, made safe for parallel echoes; TestPGWMonitorEchoesInParallel is
// new.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"vectorcore-epdg/internal/session"
)

func testSession(id string, pgw string, recovery uint8, present bool) *session.Session {
	s := session.New(id)
	s.State = session.StateS2BAccepted
	s.S2B = &session.S2BContext{
		PGWControlTEID:     1,
		PGWControlIP:       net.ParseIP(pgw),
		PGWRecovery:        recovery,
		PGWRecoveryPresent: present,
	}
	return s
}

type echoReply struct {
	recovery uint8
	present  bool
	err      error
	block    chan struct{} // when set, the echo waits for it to close
}

type monitorHarness struct {
	m        *pgwMonitor
	now      time.Time
	mu       sync.Mutex
	replies  map[string]echoReply
	echoed   []string
	released []string
	sessions []*session.Session
}

func newHarness(sessions ...*session.Session) *monitorHarness {
	h := &monitorHarness{now: time.Unix(1000, 0), replies: map[string]echoReply{}, sessions: sessions}
	h.m = newPGWMonitor(0,
		func(ctx context.Context, ip net.IP) (uint8, bool, error) {
			h.mu.Lock()
			h.echoed = append(h.echoed, ip.String())
			r := h.replies[ip.String()]
			h.mu.Unlock()
			if r.block != nil {
				select {
				case <-r.block:
				case <-ctx.Done():
				}
			}
			return r.recovery, r.present, r.err
		},
		func() []*session.Session { return h.sessions },
		func(_ context.Context, s *session.Session) {
			h.mu.Lock()
			h.released = append(h.released, s.ID)
			h.mu.Unlock()
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.m.now = func() time.Time { return h.now }
	return h
}

func (h *monitorHarness) setReply(ip string, r echoReply) {
	h.mu.Lock()
	h.replies[ip] = r
	h.mu.Unlock()
}

func (h *monitorHarness) tick(advance time.Duration) (released, echoed []string) {
	h.now = h.now.Add(advance)
	h.mu.Lock()
	h.released, h.echoed = nil, nil
	h.mu.Unlock()
	h.m.check(context.Background())
	h.mu.Lock()
	defer h.mu.Unlock()
	sort.Strings(h.released)
	return append([]string(nil), h.released...), append([]string(nil), h.echoed...)
}

func TestPGWMonitorIntervalAtLeast60s(t *testing.T) {
	if m := newPGWMonitor(10*time.Second, nil, nil, nil, nil); m.interval != minEchoInterval {
		t.Fatalf("interval = %v, want %v", m.interval, minEchoInterval)
	}
}

func TestPGWMonitorRestartCounterChange(t *testing.T) {
	h := newHarness(testSession("a", "10.0.0.1", 0, false), testSession("b", "10.0.0.1", 0, false))
	h.setReply("10.0.0.1", echoReply{recovery: 7, present: true})
	if r, e := h.tick(0); len(r) != 0 || len(e) != 1 {
		t.Fatalf("first echo: released %v echoed %v", r, e)
	}
	// Not due yet: no echo within the interval.
	if _, e := h.tick(30 * time.Second); len(e) != 0 {
		t.Fatalf("echo before the interval: %v", e)
	}
	h.setReply("10.0.0.1", echoReply{recovery: 8, present: true})
	if r, _ := h.tick(30 * time.Second); len(r) != 2 || r[0] != "a" || r[1] != "b" {
		t.Fatalf("restart: released %v, want [a b]", r)
	}
}

// Sessions with the counter from their Create Session Response are compared
// with it, also at the first echo (the PGW restarted before it).
func TestPGWMonitorSessionCounterFromCreateSession(t *testing.T) {
	h := newHarness(testSession("old", "10.0.0.1", 3, true), testSession("new", "10.0.0.1", 4, true))
	h.setReply("10.0.0.1", echoReply{recovery: 4, present: true})
	if r, _ := h.tick(0); len(r) != 1 || r[0] != "old" {
		t.Fatalf("released %v, want [old]", r)
	}
}

func TestPGWMonitorPathFailureReleasesNothing(t *testing.T) {
	h := newHarness(testSession("a", "10.0.0.1", 0, false))
	h.setReply("10.0.0.1", echoReply{recovery: 1, present: true})
	h.tick(0)
	h.setReply("10.0.0.1", echoReply{err: errors.New("no response")})
	if r, _ := h.tick(time.Minute); len(r) != 0 {
		t.Fatalf("path failure released %v", r)
	}
	// Back with another counter: restarted while unreachable.
	h.setReply("10.0.0.1", echoReply{recovery: 2, present: true})
	if r, _ := h.tick(time.Minute); len(r) != 1 {
		t.Fatalf("after the path failure: released %v, want [a]", r)
	}
}

func TestPGWMonitorPerPeerAndNoRecoveryIE(t *testing.T) {
	h := newHarness(testSession("a", "10.0.0.1", 0, false), testSession("b", "10.0.0.2", 0, false))
	h.setReply("10.0.0.1", echoReply{recovery: 1, present: true})
	h.setReply("10.0.0.2", echoReply{present: false})
	h.tick(0)
	h.setReply("10.0.0.2", echoReply{recovery: 9, present: true})
	// 10.0.0.2 had no counter before: this is its first value, nothing to compare.
	if r, e := h.tick(time.Minute); len(r) != 0 || len(e) != 2 {
		t.Fatalf("released %v echoed %v", r, e)
	}
}

func TestPGWMonitorSkipsSessionsWithoutS2B(t *testing.T) {
	gone := testSession("gone", "10.0.0.1", 0, false)
	gone.State = session.StateCleaningUp
	h := newHarness(session.New("x"), gone)
	if _, e := h.tick(0); len(e) != 0 {
		t.Fatalf("echoed %v", e)
	}
}

// A PGW that does not answer must not hold up the Echo to another one: with
// 10.0.0.1 hanging, 10.0.0.2's restart is still seen and released.
func TestPGWMonitorEchoesInParallel(t *testing.T) {
	h := newHarness(testSession("a", "10.0.0.1", 0, false), testSession("b", "10.0.0.2", 5, true))
	block := make(chan struct{})
	h.setReply("10.0.0.1", echoReply{block: block, err: errors.New("no response")})
	h.setReply("10.0.0.2", echoReply{recovery: 6, present: true})

	done := make(chan struct{})
	go func() {
		h.m.check(context.Background())
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		h.mu.Lock()
		released := append([]string(nil), h.released...)
		h.mu.Unlock()
		if len(released) == 1 && released[0] == "b" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("10.0.0.2 not handled while 10.0.0.1 hangs: released %v", released)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("check returned before the hanging echo finished")
	default:
	}
	close(block)
	<-done
}
