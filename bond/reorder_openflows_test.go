package bond

import (
	"runtime"
	"testing"
	"time"
)

func TestDefaultReorderTableIsLarge(t *testing.T) {
	if got := DefaultReorderConfig().MaxFlows; got != 32768 {
		t.Fatalf("flow table is %d, want 32768", got)
	}
}

// Only flows with a hole or a held packet are walked by the receive loop, however many idle flows the table holds.
func TestOpenListHoldsOnlyFlowsWithOutstandingWork(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	for id := uint64(1); id <= 30000; id++ {
		r.Push(id, 0, p, now) // delivered at once: nothing outstanding
	}
	if r.open.Len() != 0 {
		t.Fatalf("30000 flows with nothing outstanding, open list has %d", r.open.Len())
	}
	r.Push(40000, 0, p, now)
	r.Push(40000, 2, p, now) // held behind a real hole at 1
	if r.open.Len() != 1 {
		t.Fatalf("one flow has a held packet, open list has %d", r.open.Len())
	}
	missing := r.Missing(now.Add(100*time.Millisecond), 15*time.Millisecond, 8, nil)
	if len(missing) != 1 || missing[0].Number != 1 || missing[0].Flow != 40000 {
		t.Fatalf("expected to ask for packet 1 of flow 40000, got %v", missing)
	}
	// The hole is given up at the deadline; once its record has expired the flow leaves the list on the next scan.
	r.Poll(now.Add(time.Second))
	r.Missing(now.Add(3*time.Second), 15*time.Millisecond, 8, nil)
	if r.open.Len() != 0 {
		t.Fatalf("nothing outstanding any more, open list has %d", r.open.Len())
	}
}

func TestOpenListIsCleanedWhenFlowsAreEvictedOrExpire(t *testing.T) {
	c := DefaultReorderConfig()
	c.MaxFlows = 3
	r := reorderForTest(t, c)
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	for id := uint64(1); id <= 3; id++ {
		r.Push(id, 0, p, now)
		r.Push(id, 2, p, now) // each has a held packet
	}
	if r.open.Len() != 3 {
		t.Fatalf("three flows open, got %d", r.open.Len())
	}
	r.Push(4, 0, p, now.Add(time.Millisecond)) // evicts the least recently used flow
	if r.open.Len() != 2 || r.Stats().EvictedFlows != 1 {
		t.Fatalf("eviction must take the flow off the open list: open=%d %+v", r.open.Len(), r.Stats())
	}
	r.Poll(now.Add(121 * time.Second)) // everything idle for longer than Idle expires
	r.Push(5, 0, p, now.Add(121*time.Second))
	if r.open.Len() != 0 || r.Stats().Flows != 1 {
		t.Fatalf("expiry must take flows off the open list: open=%d %+v", r.open.Len(), r.Stats())
	}
}

// The recovery snapshot does not grow with the table, always carries what is outstanding, and restores whole.
func TestRecoverySnapshotIsBoundedAndKeepsOutstandingWork(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	r.Push(900000, 0, p, now)
	r.Push(900000, 2, p, now) // oldest flow, with a held packet behind a hole
	for id := uint64(1); id <= 6000; id++ {
		r.Push(id, 0, p, now.Add(time.Duration(id)*time.Microsecond))
	}
	state := r.SnapshotState()
	if want := snapshotIdleFlows + 1; len(state.Flows) != want {
		t.Fatalf("snapshot carries %d flows, want %d (recent idle + the one with work)", len(state.Flows), want)
	}
	found := false
	for _, f := range state.Flows {
		if f.ID == 900000 && len(f.Pending) == 1 {
			found = true
		}
	}
	if !found {
		t.Fatal("the flow with a held packet must always be in the snapshot, however old")
	}
	restored, _ := NewReorder(DefaultReorderConfig())
	if err := restored.RestoreState(state); err != nil {
		t.Fatal(err)
	}
	if restored.open.Len() != 1 || restored.Stats().BufferedPackets != 1 {
		t.Fatalf("restore lost the outstanding work: open=%d %+v", restored.open.Len(), restored.Stats())
	}
	// The held packet is released at its deadline, and a flow that was left out of the snapshot simply starts again.
	if out := restored.Poll(now.Add(time.Second)); len(out) != 1 {
		t.Fatalf("restored held packet not released, got %d", len(out))
	}
	if out := restored.Push(1, 5000, p, now.Add(2*time.Second)); len(out) != 1 {
		t.Fatalf("a flow that was left out returns as a new flow and is delivered at once, got %d", len(out))
	}
}

// With a table this size the receive loop's cost must not depend on the idle flows in it.
func BenchmarkMissingWith32kIdleFlows(b *testing.B) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	for id := uint64(1); id <= 32000; id++ {
		r.Push(id, 0, p, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Missing(now.Add(time.Second), 15*time.Millisecond, 8, nil)
		r.Poll(now.Add(time.Second))
	}
}

// A full table must stay modest in memory: this is what every exit and the client pay for the larger table.
func TestFullFlowTableMemoryIsBounded(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	for id := uint64(1); id <= 32768; id++ {
		r.Push(id, 0, p, now)
		r.Push(id, 1, p, now) // a flow that carried traffic owns its duplicate window
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("32768 active flows hold %.1f MiB (%d B per flow)", float64(used)/(1<<20), used/32768)
	if r.Stats().Flows != 32768 || used > 160<<20 {
		t.Fatalf("flows=%d memory=%d MiB", r.Stats().Flows, used>>20)
	}
	runtime.KeepAlive(r)
}
