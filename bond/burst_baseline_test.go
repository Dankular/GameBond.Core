package bond

import (
	"math/rand"
	"testing"
)

// geLoss is a Gilbert-Elliott deleter: bursts of mean length meanBurst, a burst starting with
// probability pStart per frame. Deterministic for a seed.
func geLoss(seed int64, meanBurst, pStart float64) func(n int) bool {
	r := rand.New(rand.NewSource(seed))
	left := 0
	return func(int) bool {
		if left > 0 {
			left--
			return true
		}
		if r.Float64() < pStart {
			left = int(r.ExpFloat64()*meanBurst + .5)
			if left > 0 {
				left--
			}
			return true
		}
		return false
	}
}

type geResult struct {
	sent, deleted, missing, copies, parity uint64
}

func geRun(t *testing.T, udp bool, meanBurst, pStart float64) geResult {
	missing, _, sent, deleted := stripedRecoverySim(t, udp, geLoss(7, meanBurst, pStart), true)
	return geResult{sent: sent, deleted: uint64(deleted), missing: uint64(len(missing))}
}

// Phase 1 baseline: residual loss after recovery for bursts of 1..200 frames. Report only;
// later phases must beat these numbers. Run with -run TestBurstBaseline -v.
func TestBurstBaseline(t *testing.T) {
	defer func(v bool) { burstAdaptive = v }(burstAdaptive)
	for _, adaptive := range []bool{false, true} {
		burstAdaptive = adaptive
		burstBaselinePass(t, adaptive)
	}
}

func burstBaselinePass(t *testing.T, adaptive bool) {
	for _, udp := range []bool{false, true} {
		for _, mb := range []float64{1, 4, 12, 40, 120} {
			pStart := .12 / (mb + 3) / 3 // roughly the same share of frames lost at each length
			r := geRun(t, udp, mb, pStart)
			t.Logf("BASELINE adaptive=%v udp=%v meanBurst=%.0f: sent %d deleted %d residual %d (%.3f%% of sent)",
				adaptive, udp, mb, r.sent, r.deleted, r.missing, 100*float64(r.missing)/float64(max(r.sent, 1)))
		}
	}
}
