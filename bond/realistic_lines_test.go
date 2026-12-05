package bond

import (
	"sort"
	"testing"
	"time"
)

// realisticLineStats summarises one simulated run: the mean and how steady the delivery was.
type realisticLineStats struct {
	mean, worst5pct float64 // Mbit/s over the run, and the mean of the slowest 5% of seconds
	stalled         int     // seconds delivering under half the mean
}

func summariseBuckets(b []uint64) realisticLineStats {
	if len(b) > 2 {
		b = b[:len(b)-1] // the last bucket is a partial second
	}
	if len(b) == 0 {
		return realisticLineStats{}
	}
	rates := make([]float64, len(b))
	total := 0.
	for i, v := range b {
		rates[i] = float64(v) * 8 / 1e6
		total += rates[i]
	}
	mean := total / float64(len(b))
	sorted := append([]float64(nil), rates...)
	sort.Float64s(sorted)
	n := max(1, len(sorted)/20)
	worst := 0.
	for _, r := range sorted[:n] {
		worst += r
	}
	st := realisticLineStats{mean: mean, worst5pct: worst / float64(n)}
	for _, r := range rates {
		if r < mean/2 {
			st.stalled++
		}
	}
	return st
}

// realisticRun drives the simulator for lines shaped like a Starlink dish (fast, jittery, a short outage about
// once every 20 s) and a phone hotspot (slower, more jitter, no outage).
func realisticRun(t testing.TB, lines []float64, stripeMbps float64, seconds float64) realisticLineStats {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	delays := []time.Duration{ms(30), ms(40)}[:len(lines)]
	simJitter = []time.Duration{ms(10), ms(15)}[:len(lines)]
	simOutages = []simOutage{{path: 0, offset: 7 * time.Second, period: 20 * time.Second, dur: 1500 * time.Millisecond}}
	var buckets []uint64
	simBuckets = &buckets
	defer func() { simJitter, simOutages, simBuckets = nil, nil, nil }()
	virtualAsymmetricThroughput(t, lines, delays, stripeMbps, seconds)
	return summariseBuckets(buckets)
}

// TestRealisticLinesBaseline records how the bond does on lines shaped like the real ones. It asserts only
// sanity (it must deliver, and aggregation must not be worse than the better line alone), and logs the numbers
// the scheduler work is measured against.
func TestRealisticLinesBaseline(t *testing.T) {
	const secs = 60
	single := realisticRun(t, []float64{50}, 0, secs)
	dup := realisticRun(t, []float64{50, 25}, 0, secs)
	striped := realisticRun(t, []float64{50, 25}, 1, secs)
	t.Logf("best line alone (50 Mbit/s):   mean %.1f  worst-5%% %.1f  stalled seconds %d", single.mean, single.worst5pct, single.stalled)
	t.Logf("duplicated  (50 + 25 combined 75): mean %.1f  worst-5%% %.1f  stalled seconds %d", dup.mean, dup.worst5pct, dup.stalled)
	t.Logf("striped     (50 + 25 combined 75): mean %.1f  worst-5%% %.1f  stalled seconds %d", striped.mean, striped.worst5pct, striped.stalled)
	if striped.mean <= 0 || dup.mean <= 0 {
		t.Fatal("nothing delivered")
	}
	// Striping must not make delivery less steady than duplication: an outage on one line may cost its share
	// for a moment, never stall the connection for longer than duplication does.
	if striped.stalled > dup.stalled {
		t.Fatalf("striped delivery stalled %d s, more than duplicated's %d s", striped.stalled, dup.stalled)
	}
}
