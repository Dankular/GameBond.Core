package bond

import (
	"net/netip"
	"testing"
	"time"
)

// A flow that was idle for longer than lineActive (bursty / interactive TCP) comes back while both lines are busy with
// other flows. Its first burst arrives on line A; line B's copies of the same burst are still in flight (B is 25 ms
// behind). settled() sees B's stale mark for this flow (older than lineActive) and ignores B, so the hole is declared
// "gone" and a repair is requested at once although B's twin is on its way.
func TestEvidenceHoldIdleFlowDoesNotDeclareHoleGoneWhileTwinInFlight(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	r.SetEvidenceHold(true)
	a := PathKey{1, netip.MustParseAddrPort("192.0.2.1:1")}
	b := PathKey{2, netip.MustParseAddrPort("192.0.2.2:1")}
	now := time.Unix(100, 0)
	for n := uint64(0); n < 5; n++ { // flow 7 earlier carried 0..4 on both lines
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, b)
	}
	// 400 ms pass; flow 9 keeps both lines active.
	for i := 0; i < 40; i++ {
		now = now.Add(10 * time.Millisecond)
		r.PushVia(9, uint64(i), evidenceTCPPacket(1), now, a)
		r.PushVia(9, uint64(i), evidenceTCPPacket(1), now, b)
	}
	// Flow 7 bursts again: 5 is lost on A, 6..20 arrive on A. B's copies (5..20) have not arrived yet (in flight).
	for n := uint64(6); n < 21; n++ {
		now = now.Add(100 * time.Microsecond)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
	}
	if r.EvidenceFlushes() != 0 {
		t.Fatalf("hole at 5 declared lost on every line (evidenceFlushes=%d) while line B's copy was still in flight", r.EvidenceFlushes())
	}
	if m := r.Missing(now, time.Hour, 8, nil); len(m) != 0 {
		t.Fatalf("repair requested at once for %v although the twin is only 100 us behind on B", m)
	}
}

// lineSeen and orderedFlow.lines are keyed by PathKey{Local, Remote}. A peer whose source port changes (NAT rebinding,
// roaming) adds a key each time and nothing ever removes one, so the maps grow for the life of the session.
func TestEvidenceHoldLineTablesStayBounded(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	r.SetEvidenceHold(true)
	now := time.Unix(100, 0)
	for i := 0; i < 5000; i++ {
		k := PathKey{1, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(1024+i%60000))}
		r.PushVia(7, uint64(i), evidenceTCPPacket(1), now, k)
		now = now.Add(time.Second) // each key is long dead before the next appears
	}
	if len(r.lineSeen) > 16 {
		t.Fatalf("lineSeen has %d entries after 5000 rebinds of one line", len(r.lineSeen))
	}
	if f := r.flows[7]; f != nil && len(f.lines) > 16 {
		t.Fatalf("flow has %d line marks", len(f.lines))
	}
}
