package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// budgetReceiver is a client receiver with two ready paths whose RTT and jitter are set directly.
func budgetReceiver(t *testing.T, fastRTT, fastJitter, slowRTT, slowJitter float64) *Receiver {
	t.Helper()
	codec, err := NewCodec(bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16), "client")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewReceiver(codec, 1400)
	now := time.Unix(1000, 0)
	add := func(port uint16, rtt, jitter float64) {
		p, err := r.newPath(int(port), netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), port), now)
		if err != nil {
			t.Fatal(err)
		}
		p.ready, p.hasRTT, p.rtt, p.jitter, p.last = true, true, rtt, jitter, now
	}
	add(1, fastRTT, fastJitter)
	add(2, slowRTT, slowJitter)
	return r
}

// A slow, jittery line must not set how long the fast line waits on a hole: the repair for a hole on the
// fast line comes back over the fast line, so the wait is one fast round trip plus the slow copy's expected
// skew, not the slow line's RTT and four times its jitter.
func TestHoleWaitFollowsTheFastLineNotTheSlowOne(t *testing.T) {
	r := budgetReceiver(t, .037, .002, .085, .025)
	r.updateReorderBudget()
	got := r.reorder.config.Timeout
	if got > 100*time.Millisecond {
		t.Fatalf("hole wait = %v with a 37 ms line beside an 85 ms jittery line; the slow line is setting the wait", got)
	}
	if got < 30*time.Millisecond {
		t.Fatalf("hole wait = %v is shorter than the base wait", got)
	}
}

// Without the slow line the wait is the fast line's own round trip, so losing the slow line cannot make it worse.
func TestHoleWaitWithTwoLinesIsNeverLongerThanTheSlowLineAlone(t *testing.T) {
	both := budgetReceiver(t, .037, .002, .085, .025)
	both.updateReorderBudget()
	alone := budgetReceiver(t, .037, .002, .037, .002)
	alone.updateReorderBudget()
	if both.reorder.config.Timeout < alone.reorder.config.Timeout {
		t.Fatalf("a slow line shortened the wait: %v vs %v", both.reorder.config.Timeout, alone.reorder.config.Timeout)
	}
}

// Equal lines behave as before: one round trip plus jitter still fits the repair.
func TestEqualLinesKeepTheRepairRoundTrip(t *testing.T) {
	r := budgetReceiver(t, .040, .003, .040, .003)
	r.updateReorderBudget()
	if r.reorder.config.Timeout < 40*time.Millisecond {
		t.Fatalf("hole wait = %v is shorter than one round trip on a 40 ms line", r.reorder.config.Timeout)
	}
}
