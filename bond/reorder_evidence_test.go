package bond

import (
	"net/netip"
	"testing"
	"time"
)

func evidenceTCPPacket(tag byte) []byte {
	p := make([]byte, 40)
	p[0], p[9], p[39] = 0x45, 6, tag
	return p
}

func TestEvidenceHoldWaitsForTwinThenDeliversInOrder(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	r.SetEvidenceHold(true)
	a := PathKey{1, netip.MustParseAddrPort("192.0.2.1:1")}
	b := PathKey{2, netip.MustParseAddrPort("192.0.2.2:1")}
	now := time.Unix(100, 0)
	var got []byte
	push := func(n uint64, k PathKey) {
		for _, p := range r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, k) {
			got = append(got, p[39])
		}
		now = now.Add(time.Millisecond)
	}
	for n := uint64(0); n < 5; n++ { // both lines carry 0..4
		push(n, a)
		push(n, b)
	}
	push(6, a) // line A lost 5: 6 must wait for B's copy of 5
	push(7, a)
	if len(got) != 5 {
		t.Fatalf("delivered %d before the twin, want 5 (0..4 once each)", len(got))
	}
	push(5, b) // twin arrives
	push(6, b)
	want := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	var order []byte
	seen := map[byte]bool{}
	for _, v := range got {
		if !seen[v] {
			seen[v] = true
			order = append(order, v)
		}
	}
	for i, w := range want {
		if i >= len(order) || order[i] != w {
			t.Fatalf("delivery order %v, want %v", order, want)
		}
	}
	if st := r.Stats(); st.Late != 0 || st.Skipped != 0 {
		t.Fatalf("late=%d skipped=%d, want 0 0", st.Late, st.Skipped)
	}
}

func TestEvidenceHoldAsksForRepairWhenEveryLineHasPassed(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	r.SetEvidenceHold(true)
	a := PathKey{1, netip.MustParseAddrPort("192.0.2.1:1")}
	b := PathKey{2, netip.MustParseAddrPort("192.0.2.2:1")}
	now := time.Unix(100, 0)
	for n := uint64(0); n < 5; n++ {
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, b)
	}
	// Number 5 is lost on both lines; both go on past it.
	for n := uint64(6); n < 20; n++ {
		now = now.Add(time.Millisecond)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, b)
	}
	if r.EvidenceFlushes() == 0 {
		t.Fatal("hole was not recognised as lost on every line")
	}
	missing := r.Missing(now, time.Hour, 8, nil) // a huge delay: only the evidence path can make 5 due
	if len(missing) == 0 || missing[0].Number != 5 {
		t.Fatalf("missing = %v, want number 5 requested at once", missing)
	}
}

func TestEvidenceHoldAsksForLaterHolesWithoutWaitingForTheFirst(t *testing.T) {
	r, _ := NewReorder(DefaultReorderConfig())
	r.SetEvidenceHold(true)
	a := PathKey{1, netip.MustParseAddrPort("192.0.2.1:1")}
	b := PathKey{2, netip.MustParseAddrPort("192.0.2.2:1")}
	now := time.Unix(100, 0)
	for n := uint64(0); n < 5; n++ {
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, b)
	}
	// 5 and 12 are lost on both lines; both lines go on past them.
	for n := uint64(6); n < 40; n++ {
		if n == 12 {
			continue
		}
		now = now.Add(100 * time.Microsecond) // well inside the hold timeout
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, a)
		r.PushVia(7, n, evidenceTCPPacket(byte(n)), now, b)
	}
	got := map[uint64]bool{}
	for _, m := range r.Missing(now, time.Hour, 8, nil) {
		got[m.Number] = true
	}
	if !got[5] || !got[12] {
		t.Fatalf("missing = %v, want both 5 and 12 requested at once", got)
	}
}
