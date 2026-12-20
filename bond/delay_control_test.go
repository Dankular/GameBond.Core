package bond

import "testing"

// A saturated path whose round trip balloons with no loss (a bloated buffer):
// without delay control the rate never moves; with it the rate backs off.
func runBloat(t *testing.T, control bool) *Budget {
	t.Helper()
	b, err := NewBudget(10, 10)
	if err != nil {
		t.Fatal(err)
	}
	b.delayControl = control
	type inflight struct {
		seq   uint64
		ackAt float64
		size  int
	}
	var queue []inflight
	var seq, delivered uint64
	const size = 1400
	now := 0.0
	for now < 8 {
		gap := float64(size+28) / b.rate // send exactly at the budgeted rate
		now += gap
		seq++
		if ok, _ := b.Sent(seq, size, now); ok {
			rtt := .020
			if now > 2 {
				rtt = .020 + .080 // standing queue appears at 2 s, nothing is lost
			}
			queue = append(queue, inflight{seq, now + rtt, size})
		}
		for len(queue) > 0 && queue[0].ackAt <= now {
			p := queue[0]
			queue = queue[1:]
			delivered += uint64(p.size)
			b.Acknowledge(p.seq, delivered, p.ackAt, 0)
		}
	}
	return b
}

func TestDelayControlDrainsStandingQueue(t *testing.T) {
	without := runBloat(t, false)
	with := runBloat(t, true)
	if without.rate < 1250000*.95 {
		t.Fatalf("control run lost its rate (%.0f B/s); the signal must come from delay control", without.rate)
	}
	if with.delayBackoffs == 0 {
		t.Fatalf("no delay backoff on a standing 80 ms queue: stats %v", with.Stats())
	}
	if with.rate > without.rate*.8 {
		t.Fatalf("rate %.0f not meaningfully below the uncontrolled %.0f", with.rate, without.rate)
	}
	if with.rate < with.minimum {
		t.Fatalf("rate fell below the floor: %.0f < %.0f", with.rate, with.minimum)
	}
}

func TestDelayControlIgnoresSparseTraffic(t *testing.T) {
	b, _ := NewBudget(10, 10)
	b.delayControl = true
	var delivered uint64
	now := 0.0
	for seq := uint64(1); seq <= 400; seq++ { // 100 kB/s on a 1.25 MB/s path, with 100 ms of delay
		now += .014
		b.Sent(seq, 1400, now)
		delivered += 1400
		b.Acknowledge(seq, delivered, now+.1, 0)
	}
	if b.delayBackoffs != 0 {
		t.Fatalf("sparse (app-limited) traffic was throttled: %d backoffs", b.delayBackoffs)
	}
}

// After a standing queue clears, an assertive path must get its rate back in
// seconds, not minutes; otherwise every backoff permanently starves the link.
func TestAssertiveDelayControlRecovers(t *testing.T) {
	b, err := NewBudget(10, 100)
	if err != nil {
		t.Fatal(err)
	}
	b.delayControl, b.delayAssertive = true, true
	b.rate, b.startup = 80*125000, false
	type inflight struct {
		seq   uint64
		ackAt float64
		size  int
	}
	var queue []inflight
	var seq, delivered uint64
	const size = 1400
	now, low := 0.0, b.rate
	for now < 20 {
		now += float64(size+28) / b.rate
		seq++
		if ok, _ := b.Sent(seq, size, now); ok {
			rtt := .030
			if now > 2 && now < 5 {
				rtt = .030 + .060 // a 60 ms standing queue for three seconds
			}
			queue = append(queue, inflight{seq, now + rtt, size})
		}
		for len(queue) > 0 && queue[0].ackAt <= now {
			p := queue[0]
			queue = queue[1:]
			delivered += uint64(p.size)
			b.Acknowledge(p.seq, delivered, p.ackAt, 0)
		}
		if now > 5 && b.rate < low {
			low = b.rate
		}
	}
	if b.delayBackoffs == 0 {
		t.Fatal("no backoff during the queue")
	}
	if b.rate < 60*125000 {
		t.Fatalf("rate only recovered to %.1f Mbps within 15 s of the queue clearing", b.rate/125000)
	}
}

// A line buried in its own redundancy copies looks app-limited (copies bypass the pacer, so the paced rate in use
// is far below the configured ceiling) yet carries a deep standing queue. It must be flagged bloated so copies stay
// off it, and the flag must lapse once the queue is gone.
func TestStandingQueueFlagsPathBloatedEvenWhenAppLimited(t *testing.T) {
	b, _ := NewBudget(100, 100) // ceiling far above what is sent
	var delivered uint64
	now := 0.0
	step := func(rtt float64, n int) {
		for i := 0; i < n; i++ {
			seq := uint64(int(delivered)/1400 + 1)
			now += .02
			b.Sent(seq, 1400, now)
			delivered += 1400
			b.Acknowledge(seq, delivered, now+rtt, 0)
		}
	}
	step(.040, 200) // establish a 40 ms base
	if b.Bloated(now) {
		t.Fatal("a clean path must not be flagged bloated")
	}
	step(.200, 400) // 160 ms standing queue appears; traffic is still ~1% of the ceiling
	if !b.appLimited {
		t.Fatalf("test premise: the path should look app-limited, stats %v", b.Stats())
	}
	if !b.Bloated(now) {
		t.Fatalf("a 160 ms standing queue was not flagged bloated: srtt %.3f", b.srtt)
	}
	if b.Bloated(now + bloatedHold + .5) {
		t.Fatal("the flag must lapse when the queue is not re-measured, so copies probe the path again")
	}
}

func TestSteadyHighRTTIsNotBloat(t *testing.T) {
	b, _ := NewBudget(100, 100)
	var delivered uint64
	now := 0.0
	for seq := uint64(1); seq <= 600; seq++ { // a long, steady 150 ms path has no queue
		now += .02
		b.Sent(seq, 1400, now)
		delivered += 1400
		b.Acknowledge(seq, delivered, now+.15, 0)
	}
	if b.Bloated(now) {
		t.Fatal("propagation delay alone must not count as a standing queue")
	}
}

// A jittery line's RTT variance must not hide a deep standing queue: with ~60 ms of jitter the variance-scaled delay
// threshold sits far above the queue, but copies must still keep off a line holding 150 ms of it.
func TestJitteryPathWithDeepQueueIsStillBloated(t *testing.T) {
	b, _ := NewBudget(100, 100)
	var delivered uint64
	now := 0.0
	step := func(rtt, jitter float64, n int) {
		for i := 0; i < n; i++ {
			seq := uint64(int(delivered)/1400 + 1)
			now += .02
			b.Sent(seq, 1400, now)
			delivered += 1400
			j := jitter
			if i%2 == 0 {
				j = -jitter
			}
			b.Acknowledge(seq, delivered, now+rtt+j, 0)
		}
	}
	step(.060, 0, 200)
	step(.230, .060, 500) // base 60 ms, ~170 ms of queue, +-60 ms jitter
	if !b.Bloated(now) {
		t.Fatalf("a deep queue on a jittery line was not flagged: srtt %.3f var %.3f", b.srtt, b.rttVar)
	}
}

// offeredRun drives a path whose configured rate is far above what is offered: it sends offeredMbps of traffic through a
// rateMbps ceiling, with a standing queue of extra seconds on the round trip between from and until. The pacer's own
// rate is returned along with the budget.
// The queue is present while now is within (from, until) and, when capMbps is positive, only while the pacer allows more
// than capMbps: a line that carries capMbps and buffers whatever is sent above it.
func offeredRun(t *testing.T, offeredMbps, ceilingMbps, extra, from, until, end, capMbps float64) (*Budget, float64) {
	t.Helper()
	b, err := NewBudget(10, ceilingMbps)
	if err != nil {
		t.Fatal(err)
	}
	b.delayControl, b.delayAssertive = true, true
	b.rate, b.startup = ceilingMbps*125000, true
	type inflight struct {
		seq   uint64
		ackAt float64
		size  int
	}
	var queue []inflight
	var seq, delivered uint64
	const size = 1400
	now, lowest := 0.0, b.rate
	for now < end {
		now += float64(size+28) / (offeredMbps * 125000)
		seq++
		if ok, _ := b.Sent(seq, size, now); ok {
			rtt := .030
			if now > from && now < until && (capMbps <= 0 || b.rate > capMbps*125000) {
				rtt += extra
			}
			queue = append(queue, inflight{seq, now + rtt, size})
		}
		for len(queue) > 0 && queue[0].ackAt <= now {
			p := queue[0]
			queue = queue[1:]
			delivered += uint64(p.size)
			b.Acknowledge(p.seq, delivered, p.ackAt, 0)
		}
		if now > from && b.rate < lowest {
			lowest = b.rate
		}
	}
	return b, lowest
}

// The exit's case: 45 Mbit/s offered through a 140 Mbit/s ceiling with a 100 ms standing queue (the exit's own numbers:
// app_limited, no delay samples, still in startup, no cut). The first cut must come within a second of the queue and
// take the rate well below the ceiling.
func TestStandingQueueBelowTheCeilingCutsTheRate(t *testing.T) {
	b, lowest := offeredRun(t, 45, 140, .100, 2, 1e9, 14, 60)
	if b.delayBackoffs == 0 {
		t.Fatalf("a 100 ms standing queue under a 140 Mbit/s ceiling never cut the rate: %v", b.Stats())
	}
	// The line carries 60 Mbit/s and buffers anything above it: the rate must settle near what is carried, not near the
	// ceiling, and must not collapse below what is being delivered.
	if b.rate > 75*125000 {
		t.Fatalf("rate still %.0f Mbit/s of a 140 ceiling for 45 offered (line carries 60)", b.rate/125000)
	}
	if lowest < 45*125000 {
		t.Fatalf("rate fell to %.1f Mbit/s, below the 45 Mbit/s being delivered", lowest/125000)
	}
}

// Sparse traffic with a deep queue is not ours to fix: a few Mbit/s must not be throttled.
func TestStandingQueueUnderSparseOwnLoadIsLeftAlone(t *testing.T) {
	b, _ := offeredRun(t, 1, 140, .100, 2, 1e9, 12, 0)
	if b.delayBackoffs != 0 {
		t.Fatalf("1 Mbit/s of traffic was throttled for a queue it did not build: %d backoffs", b.delayBackoffs)
	}
}
