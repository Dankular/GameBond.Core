package bond

import (
	"testing"
	"time"
)

func freshFlowPayload(proto byte) []byte {
	if proto == 0 { // IPv6-style: version nibble 6, not classified as TCP or UDP
		p := make([]byte, 60)
		p[0] = 0x60
		return p
	}
	p := make([]byte, 40)
	p[0], p[9] = 0x45, proto
	return p
}

// A flow the receiver has just (re)created must start at the first packet it sees. Live, the table is full, flows
// are evicted all the time and every one that returned at sequence N reported N packets skipped and lost.
func TestRecreatedFlowStartsAtItsFirstSequence(t *testing.T) {
	for name, proto := range map[string]byte{"non-tcp-udp": 0, "udp": 17, "tcp": 6} {
		t.Run(name, func(t *testing.T) {
			r, err := NewReorder(DefaultReorderConfig())
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1000, 0)
			p := freshFlowPayload(proto)
			for i, n := range []uint64{500, 501, 502} {
				if out := r.Push(7, n, p, now.Add(time.Duration(i)*time.Millisecond)); len(out) != 1 {
					t.Fatalf("packet %d of a returning flow must be delivered at once, got %d", n, len(out))
				}
			}
			if out := r.Poll(now.Add(time.Second)); len(out) != 0 {
				t.Fatalf("nothing should be waiting, timer released %d", len(out))
			}
			if st := r.Stats(); st.Skipped != 0 || st.Lost != 0 || st.Gaps != 0 || st.DeadlineFlushes != 0 {
				t.Fatalf("a returning flow invented a hole: %+v", st)
			}
		})
	}
}

// The baseline is only for the first packet. A real hole later in the flow is still waited for, counted and, when
// nothing fills it, lost.
func TestRealHoleAfterTheFirstPacketIsStillCounted(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	r.Push(3, 900, p, now)
	r.Push(3, 901, p, now.Add(time.Millisecond))
	if out := r.Push(3, 903, p, now.Add(2*time.Millisecond)); len(out) != 0 {
		t.Fatalf("903 is ahead of a real hole (902) and must wait, delivered %d", len(out))
	}
	if out := r.Poll(now.Add(time.Second)); len(out) != 1 {
		t.Fatalf("after the timeout 903 is released, got %d", len(out))
	}
	if st := r.Stats(); st.Skipped != 1 || st.Lost != 1 {
		t.Fatalf("one real packet (902) never arrived: %+v", st)
	}
}

// A genuinely new flow whose first packets are overtaken by a few still waits for them: real reordering at the
// start of a flow is not a flow returning.
func TestNewFlowStillWaitsForAFewOvertakenStartPackets(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	if out := r.Push(8, 3, p, now); len(out) != 0 {
		t.Fatalf("3 is ahead of 0..2 and must wait, delivered %d", len(out))
	}
	r.Push(8, 1, p, now.Add(time.Millisecond))
	r.Push(8, 2, p, now.Add(2*time.Millisecond))
	if out := r.Push(8, 0, p, now.Add(3*time.Millisecond)); len(out) != 4 {
		t.Fatalf("0 arrives and releases 0..3 in order, got %d", len(out))
	}
	if st := r.Stats(); st.Skipped != 0 || st.Lost != 0 {
		t.Fatalf("nothing was lost: %+v", st)
	}
}

// If the real first packet of a brand-new flow is overtaken and the wait runs out, it is still delivered, late.
func TestOvertakenFirstPacketIsStillDeliveredLate(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	if out := r.Push(5, 1, p, now); len(out) != 0 {
		t.Fatalf("1 is ahead of 0 and waits, delivered %d", len(out))
	}
	if out := r.Poll(now.Add(time.Second)); len(out) != 1 {
		t.Fatalf("the wait ran out and 1 is released, got %d", len(out))
	}
	if out := r.Push(5, 0, p, now.Add(1100*time.Millisecond)); len(out) != 1 {
		t.Fatalf("0 arrives after the wait and must still be delivered (late), got %d", len(out))
	}
	if st := r.Stats(); st.Late != 1 {
		t.Fatalf("0 was late: %+v", st)
	}
}

func TestRebasedFlowsAreCounted(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	now := time.Unix(1000, 0)
	p := freshFlowPayload(0)
	r.Push(1, 500, p, now)  // returning flow
	r.Push(2, 3, p, now)    // genuinely new flow, a few packets overtaken: not rebased
	r.Push(3, 9000, p, now) // returning flow
	if got := r.RebasedFlows(); got != 2 {
		t.Fatalf("rebased flows = %d, want 2", got)
	}
}
