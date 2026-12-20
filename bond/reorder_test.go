package bond

import (
	"bytes"
	"math"
	"testing"
	"time"
)

func reorderForTest(t *testing.T, c ReorderConfig) *Reorder {
	t.Helper()
	r, e := NewReorder(c)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestIndependentOrderingAndImmediateLateFirstArrival(t *testing.T) {
	r := reorderForTest(t, DefaultReorderConfig())
	now := time.Now()
	if got := r.Push(1, 1, []byte("b"), now); len(got) != 0 {
		t.Fatal("gap delivered early")
	}
	if got := r.Push(2, 0, []byte("other"), now); len(got) != 1 {
		t.Fatal("unrelated flow blocked")
	}
	got := r.Push(1, 0, []byte("a"), now)
	if len(got) != 2 || string(got[0])+string(got[1]) != "ab" {
		t.Fatal("ordering differs")
	}
	r.Push(1, 3, []byte("d"), now)
	got = r.Poll(now.Add(31 * time.Millisecond))
	if len(got) != 1 || string(got[0]) != "d" {
		t.Fatal("deadline did not release")
	}
	got = r.Push(1, 2, []byte("c"), now.Add(32*time.Millisecond))
	if len(got) != 1 {
		t.Fatal("manufactured loss of a late first arrival")
	}
	if got = r.Push(1, 2, []byte("c"), now.Add(33*time.Millisecond)); len(got) != 0 {
		t.Fatal("repair duplicate delivered twice")
	}
	if r.Stats().Late != 1 || r.Stats().Skipped != 1 {
		t.Fatal(r.Stats())
	}
}
func TestGapDeadlineCannotBeExtendedAndRepairRequestsAreBounded(t *testing.T) {
	r := reorderForTest(t, DefaultReorderConfig())
	now := time.Now()
	// A real flow start, then a hole too big to chase (a first packet this far ahead would just rebase the flow).
	r.Push(1, 0, []byte("w"), now)
	r.Push(1, 1000000, []byte("x"), now)
	r.Push(1, 1000001, []byte("y"), now.Add(25*time.Millisecond))
	if len(r.Missing(now.Add(20*time.Millisecond), 15*time.Millisecond, 4, nil)) != 4 {
		t.Fatal("missing range unbounded or absent")
	}
	got := r.Poll(now.Add(30 * time.Millisecond))
	if len(got) != 2 {
		t.Fatal("later arrival extended the first gap deadline")
	}
}
func TestReorderCapacityOwnershipAndExpiration(t *testing.T) {
	c := DefaultReorderConfig()
	c.MaxFlows = 2
	c.MaxPackets = 2
	c.MaxBytes = 4
	r := reorderForTest(t, c)
	now := time.Now()
	p := []byte("ab")
	r.Push(1, 2, p, now)
	p[0] = 'z'
	r.Push(2, 2, []byte("cd"), now.Add(time.Millisecond))
	got := r.Push(1, 1, []byte("q"), now.Add(2*time.Millisecond))
	if len(got) != 2 || string(got[0]) != "q" || string(got[1]) != "ab" {
		t.Fatal("capacity skipped predecessor or borrowed buffered memory", got)
	}
	r.Push(3, 1, []byte("ef"), now)
	s := r.Stats()
	if s.Flows != 2 || s.EvictedFlows != 1 || s.BufferedBytes > 4 || s.BufferedPackets > 2 {
		t.Fatal(s)
	}
	r.Poll(now.Add(121 * time.Second))
	s = r.Stats()
	if s.Flows != 0 || s.BufferedPackets != 0 || s.BufferedBytes != 0 || s.DroppedPackets != 2 {
		t.Fatal(s)
	}
}
func TestSequenceMaxDoesNotWrapOrIterateMissingRange(t *testing.T) {
	c := DefaultReorderConfig()
	c.Timeout = 0
	r := reorderForTest(t, c)
	now := time.Now()
	if len(r.Push(1, math.MaxUint64, []byte("end"), now)) != 1 {
		t.Fatal("max sequence not released")
	}
	if len(r.Push(1, math.MaxUint64, []byte("end"), now)) != 0 {
		t.Fatal("max duplicate delivered")
	}
	if len(r.Push(1, math.MaxUint64-1, []byte("late"), now)) != 1 {
		t.Fatal("late arrival suppressed")
	}
	if r.Stats().Skipped != 0 {
		t.Fatal("a flow that starts at the end of the sequence space has no hole behind it", r.Stats())
	}
}
func TestGapAccountingClampsAtMax(t *testing.T) {
	r := reorderForTest(t, DefaultReorderConfig())
	r.stats.Skipped = math.MaxUint64 - 5
	r.gap(&orderedFlow{}, 10, []byte("x"))
	if r.stats.Skipped != math.MaxUint64 {
		t.Fatal("gap accounting overflow", r.stats.Skipped)
	}
}
func BenchmarkOrderedReceive(b *testing.B) {
	r, _ := NewReorder(DefaultReorderConfig())
	payload := bytes.Repeat([]byte{1}, 1200)
	now := time.Now()
	b.SetBytes(1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Push(1, uint64(i), payload, now)
	}
}

// Striping across lines of different delay skips a number every few packets and fills it a moment
// later. Those short-lived holes must not push a hole for a packet that really was lost out of the
// table before the exit gets to ask for it.
func TestRealHoleSurvivesAFloodOfShortLivedHoles(t *testing.T) {
	r := reorderForTest(t, DefaultReorderConfig())
	pkt := func(n uint64) []byte {
		p := make([]byte, 100)
		p[0], p[9] = 0x45, 6
		p[20] = byte(n)
		return p
	}
	now := time.Now()
	r.Push(1, 0, pkt(0), now)
	r.Push(1, 1, pkt(1), now)
	r.Push(1, 3, pkt(3), now) // packet 2 never comes: the hole to keep
	next := uint64(4)
	for i := 0; i < 3*maxHoles; i++ {
		at := now.Add(time.Duration(i) * 50 * time.Microsecond)
		r.Push(1, next+1, pkt(next+1), at) // arrives ahead of next: a hole...
		r.Push(1, next, pkt(next), at)     // ...which the other line fills straight away
		next += 2
	}
	got := r.Missing(now.Add(500*time.Millisecond), 15*time.Millisecond, 8, nil)
	found := false
	for _, m := range got {
		found = found || m.Number == 2
	}
	if !found {
		t.Fatalf("the hole for the lost packet 2 was evicted by short-lived holes; Missing returned %v", got)
	}
	if f := r.flows[1]; len(f.holes) > maxHoles {
		t.Fatalf("hole table grew past its cap: %d", len(f.holes))
	}
}

// A hole followed by an ICMP packet, or an ARP frame, is a loss too. The TCP and UDP counts must not be the only ones, or
// the total says packets never arrived while both protocol counts read zero.
func TestSkippedHolesOfOtherProtocolsAreCountedAsOther(t *testing.T) {
	r, err := NewReorder(DefaultReorderConfig())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	icmp := make([]byte, 28)
	icmp[0], icmp[9] = 0x45, 1
	r.Push(5, 0, icmp, now)
	r.Push(5, 3, icmp, now) // numbers 1 and 2 are missing
	r.Poll(now.Add(31 * time.Millisecond))
	st := r.Stats()
	if st.Skipped == 0 || st.SkippedOther != st.Skipped || st.SkippedTCP != 0 || st.SkippedUDP != 0 {
		t.Fatalf("skipped %d, of which other %d tcp %d udp %d", st.Skipped, st.SkippedOther, st.SkippedTCP, st.SkippedUDP)
	}
	if st.Lost != st.LostOther || st.LostOther == 0 {
		t.Fatalf("lost %d but only %d counted as other", st.Lost, st.LostOther)
	}
}
