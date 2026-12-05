package bond

import (
	"fmt"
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
