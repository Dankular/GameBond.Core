package bond

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"
	"time"
)

// benchSenderWithRepairs builds just the sender fields SnapshotState reads: n cached repair payloads of
// payloadLen bytes and flows send flows. The live exit keeps tens of thousands of repair payloads.
func benchSenderWithRepairs(n, flows, payloadLen int) *Sender {
	s := &Sender{flows: map[string]*sendFlow{}, repairs: map[MissingPacket]*repairEntry{}}
	s.lru.Init()
	s.repairOrder.Init()
	for i := 0; i < flows; i++ {
		f := &sendFlow{key: fmt.Sprintf("flow-%d", i), id: uint64(i + 1), number: uint64(i * 7), last: time.Now()}
		f.lru = s.lru.PushBack(f)
		s.flows[f.key] = f
	}
	for i := 0; i < n; i++ {
		key := MissingPacket{Flow: uint64(i%flows + 1), Number: uint64(i)}
		e := &repairEntry{key: key, payload: make([]byte, payloadLen), at: time.Now()}
		e.order = s.repairOrder.PushBack(e)
		s.repairs[key] = e
	}
	return s
}

// BenchmarkSenderSnapshotState measures what the exit pays every 100 ms for a failover snapshot.
func BenchmarkSenderSnapshotState(b *testing.B) {
	for _, n := range []int{1000, 20000, 60000} {
		b.Run(fmt.Sprintf("repairs=%d", n), func(b *testing.B) {
			s := benchSenderWithRepairs(n, 400, 1100)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = s.SnapshotState()
			}
		})
	}
}

// A snapshot shares cached payload slices with the live sender, so nothing may rewrite a cached payload in
// place. The standby apply path is the one writer; this pins that it replaces the slice.
func TestSnapshotSharesPayloadsButApplyNeverRewritesThem(t *testing.T) {
	s := benchSenderWithRepairs(50, 5, 100)
	first := s.SnapshotState()
	if len(first.Repairs) != 50 {
		t.Fatalf("snapshot has %d repairs", len(first.Repairs))
	}
	want := append([]byte(nil), first.Repairs[0].Payload...)

	s.r = &Receiver{handshake: &ServerHandshake{hasPeer: true}}
	delta := SenderState{Version: senderStateVersion, Flows: first.Flows, Stats: first.Stats}
	changed := first.Repairs[0]
	changed.Payload = make([]byte, 100)
	for i := range changed.Payload {
		changed.Payload[i] = 0xEE
	}
	delta.Repairs = []RepairEntryState{changed}
	if err := s.ApplyReplicatedStateDelta(delta); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !bytes.Equal(first.Repairs[0].Payload, want) {
		t.Fatal("applying a delta rewrote a payload that an earlier snapshot still references")
	}
	if got := s.repairs[changed.Key].payload; !bytes.Equal(got, changed.Payload) {
		t.Fatal("applied payload was not stored")
	}
}

// A snapshot must not copy payload bytes. 20000 cached 1100-byte payloads are 22 MB; the budget is a tenth of
// that, so reintroducing a per-payload copy (the 2026-12 ionos saturation) fails the build.
func TestSnapshotStateAllocationBudget(t *testing.T) {
	s := benchSenderWithRepairs(20000, 400, 1100)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const rounds = 10
	for i := 0; i < rounds; i++ {
		_ = s.SnapshotState()
	}
	runtime.ReadMemStats(&after)
	perSnapshot := (after.TotalAlloc - before.TotalAlloc) / rounds
	if perSnapshot > 22_000_000/10 {
		t.Fatalf("SnapshotState allocates %d bytes per snapshot of 20000 repairs; payloads are being copied", perSnapshot)
	}
}
