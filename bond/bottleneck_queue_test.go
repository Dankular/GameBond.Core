package bond

import (
	"math"
	"testing"
)

// bottleneckRun drives a path with a real FIFO bottleneck: capMbps of service rate, a buffer deep enough never to drop,
// base propagation rtt seconds, and crossMbps of unpaced traffic (redundancy copies, other flows) sharing the queue. The
// sender is saturated, so it sends exactly as fast as the budget allows. It returns the budget, the queueing delay in
// seconds at the end of the run and the mean queueing delay over its last quarter.
func bottleneckRun(t *testing.T, startMbps, capMbps, crossMbps, rtt, end float64) (*Budget, float64, float64) {
	b, left, mean, _ := bottleneckRunTimed(t, startMbps, capMbps, crossMbps, rtt, end)
	return b, left, mean
}

// bottleneckRunTimed also returns the seconds during which the queue held more than 250 ms.
func bottleneckRunTimed(t *testing.T, startMbps, capMbps, crossMbps, rtt, end float64) (*Budget, float64, float64, float64) {
	t.Helper()
	b, err := NewBudget(startMbps, 300)
	if err != nil {
		t.Fatal(err)
	}
	b.delayControl, b.delayAssertive = true, true
	type inflight struct {
		seq   uint64
		ackAt float64
		size  int
	}
	var queue []inflight
	var seq, delivered uint64
	const size = 1400
	service := capMbps * 125000
	cross := crossMbps * 125000
	now, free := 0.0, 0.0 // free: when the bottleneck finishes what it holds
	var sum, n, deep float64
	var last float64
	for now < end {
		if len(queue) > 0 && (len(b.pending) >= b.pendingCap || b.inflight+size > math.Max(size, float64(b.Window()))) {
			now = math.Max(now, queue[0].ackAt) // window full: wait for the next acknowledgement
			p := queue[0]
			queue = queue[1:]
			delivered += uint64(p.size)
			b.Acknowledge(p.seq, delivered, p.ackAt, 0)
			continue
		}
		now += float64(size+28) / b.rate
		seq++
		if ok, _ := b.Sent(seq, size, now); ok {
			// Cross traffic that arrived since the last packet joins the queue first.
			if cross > 0 && last > 0 {
				free = math.Max(free, last) + (now-last)*cross/service
			}
			start := math.Max(now, free)
			free = start + float64(size+28)/service
			queue = append(queue, inflight{seq, free + rtt, size})
			if start-now > .25 {
				deep += float64(size+28) / b.rate
			}
			if now > end*.75 {
				sum += start - now
				n++
			}
		}
		last = now
		for len(queue) > 0 && queue[0].ackAt <= now {
			p := queue[0]
			queue = queue[1:]
			delivered += uint64(p.size)
			b.Acknowledge(p.seq, delivered, p.ackAt, 0)
		}
	}
	mean := 0.
	if n > 0 {
		mean = sum / n
	}
	return b, math.Max(0, free-now), mean, deep
}

// A 14 Mbit/s path (the Starlink line, measured at the exit) must not be left holding a standing queue of hundreds of
// milliseconds: the exit measured 713 ms of queue with the rate at 14.1 Mbit/s against 13.8 Mbit/s delivered.
func TestSaturatedSlowPathDoesNotHoldAStandingQueue(t *testing.T) {
	for _, cross := range []float64{0, 3} {
		b, _, mean := bottleneckRun(t, 100, 14, cross, .035, 300)
		t.Logf("cross %.0f Mbit/s: rate %.1f Mbit/s delivery %.1f Mbit/s queue %.0f ms backoffs %d increases %d", cross, b.rate/125000, b.deliveryRate/125000, mean*1000, b.delayBackoffs, b.increases)
		if mean > .15 {
			t.Errorf("cross %.0f: mean standing queue %.0f ms over the last quarter", cross, mean*1000)
		}
	}
}

// Unsaturating a buried line: the startup burst at 100 Mbit/s into a 14 Mbit/s line builds a deep queue; it must be
// emptied in seconds, not left to bleed out 10% per two round trips (the exit held 700 ms for minutes).
func TestBuriedPathDrainsQuickly(t *testing.T) {
	_, _, _, deep := bottleneckRunTimed(t, 100, 14, 0, .035, 120)
	t.Logf("queue above 250 ms for %.1f s", deep)
	if deep > 2 {
		t.Errorf("queue stayed above 250 ms for %.1f s", deep)
	}
}
