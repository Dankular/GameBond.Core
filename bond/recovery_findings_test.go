package bond

import (
	"testing"
	"time"
)

// (c) Game packets are copied onto every line even when bulk has filled each line to its cap.
func TestGameCopiesReachEveryLineWhileBulkSaturatesThem(t *testing.T) {
	rates := []float64{10, 50, 100}
	s := newLineSim(t, rates, []time.Duration{ms(40), ms(15), ms(5)}, 1, 3, true)
	s.run(3*time.Second, true, 0) // budgets climb, lines fill to their caps
	s.reset()
	s.gameSent = 0
	const secs = 6
	s.run(secs*time.Second, true, 10*time.Millisecond)
	s.flush()
	n := int(s.gameSent)
	for i := range rates {
		got := s.kinds[i][Data] + s.kinds[i][DataCopy]
		t.Logf("line %d (%.0f Mbit): game frames %d of %d, wire %.1f Mbit/s", i, rates[i], got, n, float64(s.wireBytes[i])*8/secs/1e6)
		if got < n*99/100 {
			t.Errorf("line %d carried %d of %d game packets: bulk crowded the copies out", i, got, n)
		}
		if w := float64(s.wireBytes[i]) * 8 / secs / 1e6; w > 1.06*rates[i] {
			t.Errorf("line %d put %.1f Mbit/s on the wire, more than its %.0f Mbit/s cap allows even with priority slack", i, w, rates[i])
		}
	}
	for id, c := range s.gameGot {
		if c != 1 {
			t.Fatalf("game packet %d delivered %d times", id, c)
		}
	}
}

// (b) A DataCopy makes the exit expect a copy on every line its own role logic would use. If
// our groups leave a line out, the frame must go as plain Data so that line is not blamed.
func TestGroupsThatExcludeALineDoNotClaimCopyExpectation(t *testing.T) {
	run := func(gameplay uint32) (copies, plain [3]int) {
		s := newLineSim(t, []float64{50, 50, 20}, []time.Duration{ms(10), ms(12), ms(20)}, 0, 3, true)
		s.sender.EnableLossTracking(true)
		s.sender.SetPathGroups(0, 1<<0, false)
		s.sender.SetPathGroups(1, 1<<0, false)
		s.sender.SetPathGroups(2, 1<<1, false)
		s.sender.SetClassGroups(ClassGameplay, gameplay)
		s.reset()
		s.run(2*time.Second, false, 10*time.Millisecond)
		s.flush()
		for i := range copies {
			copies[i], plain[i] = s.kinds[i][DataCopy], s.kinds[i][Data]
		}
		return
	}
	copies, plain := run(1 << 0) // gameplay on lines 0 and 1 only
	if copies != [3]int{} || plain[0] == 0 || plain[1] == 0 || plain[2] != 0 {
		t.Errorf("game on group 0 only: want plain Data on lines 0,1 and no DataCopy anywhere, got DataCopy %v Data %v", copies, plain)
	}
	copies, plain = run(1<<0 | 1<<1) // gameplay on all three lines
	if copies[0] == 0 || copies[1] == 0 || copies[2] == 0 || plain != [3]int{} {
		t.Errorf("game on every group: want DataCopy on all three lines, got DataCopy %v Data %v", copies, plain)
	}
}

// (d) A trickle of acks keeps lossAt fresh, but the smoothed loss only moves on a bigger epoch. An
// old burst of loss must not read as current, and must not be blended into the next measurement.
func TestStaleSmoothedLossIsNotCurrentAndRestartsOnNextMeasurement(t *testing.T) {
	s := newLineSim(t, []float64{50, 50}, []time.Duration{ms(10), ms(12)}, 0, 2, true)
	p := s.cPath(0)
	b := p.budget
	now := s.cr.seconds(s.now)

	b.lossSeen, b.lossAt, b.lossEWMA, b.lossEWSet, b.lossEWAt = true, now-.1, .10, true, now-10
	if got := s.sender.lossEstimate(p, now); got != 0 {
		t.Errorf("a 10 s old smoothed loss of 10%% reads %.3f while lossAt is fresh; want 0", got)
	}
	b.lossEWAt = now - 1
	if got := s.sender.lossEstimate(p, now); got != .10 {
		t.Errorf("a 1 s old smoothed loss reads %.3f, want 0.10", got)
	}

	measure := func(ewAt float64) float64 {
		b.lossEWMA, b.lossEWSet, b.lossEWAt = .10, true, ewAt
		b.hasEpoch, b.epochStarted, b.rawSRTT = true, now-1, .02
		b.epochRetired, b.epochDelivered = 20000, 20000 // a clean epoch
		b.measure(now)
		return b.lossEWMA
	}
	if got := measure(now - 10); got != 0 {
		t.Errorf("clean epoch after a stale 10%% estimate: smoothed loss %.3f, want 0 (restart, not blend)", got)
	}
	if got := measure(now - 1); got < .05 || got > .07 {
		t.Errorf("clean epoch after a fresh 10%% estimate: smoothed loss %.3f, want about 0.06 (blend)", got)
	}
}
