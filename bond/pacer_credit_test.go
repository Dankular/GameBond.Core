package bond

import (
	"strings"
	"testing"
	"time"
)

// pacerCreditRun: primaries released in the first 300 ms of simulated time, per path count, at a given wake interval
func pacerCreditRun(t *testing.T, paths int, rateMbps float64, step time.Duration, filterSecond bool) (primMbps, wireMbps float64) {
	f, s, _ := senderFixture(&testing.T{}, paths)
	s.lossTiered = false
	for _, p := range s.r.paths {
		p.budget.UseLiveLimits()
		p.budget.rate = rateMbps * 125000
		p.budget.startup = false
	}
	q, _ := NewTransmitQueue(s, 8192, 16<<20)
	now := f.now
	var prim, wire int
	steps := int(300 * time.Millisecond / step)
	for i := 0; i < steps; i++ {
		for q.Stats().QueuedPackets < 2000 {
			if !q.Enqueue(QueuedPacket{Payload: tcpPacket(strings.Repeat("x", 1200)), Flow: "bulk", Expires: now.Add(time.Second)}) {
				break
			}
		}
		for _, p := range s.r.paths {
			p.last = now
		}
		q.Pump(now, func(d Datagram) error { wire += len(d.Frame); return nil })
		now = now.Add(step)
	}
	prim = int(s.Stats().PayloadBytes)
	secs := (time.Duration(steps) * step).Seconds()
	return float64(prim) * 8 / secs / 1e6, float64(wire) * 8 / secs / 1e6
}

// Copies are charged to a line's rate clock with the same burst credit as primaries. Before, a copy restarted the clock
// at "now", so two duplicated lines released about one packet per wakeup: 49.6 of ~92 Mbit/s of payload at a 1 ms wake.
func TestDuplicatedLinesReachLineRateAtCoarseWakeups(t *testing.T) {
	for _, n := range []int{1, 2} {
		for _, step := range []time.Duration{50 * time.Microsecond, 200 * time.Microsecond, time.Millisecond} {
			p, w := pacerCreditRun(t, n, 100, step, false)
			t.Logf("paths=%d rate=100 wake=%-6v payload %.1f Mbit/s wire %.1f Mbit/s", n, step, p, w)
			if p < 85 {
				t.Errorf("paths=%d wake=%v: payload %.1f Mbit/s is far below the 100 Mbit/s line (~92 expected)", n, step, p)
			}
		}
	}
}
