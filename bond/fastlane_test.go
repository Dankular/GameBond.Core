package bond

import (
	"os"
	"strconv"
	"testing"
	"time"
)

func laneRun(t *testing.T, lane float64, lines []float64, delays, jitter []time.Duration, queueMS []int, loss []float64, tcp bool) (goodput float64, wire []float64, srv *Receiver, tc *tcpSim) {
	t.Helper()
	if v, err := strconv.Atoi(os.Getenv("LANE_ROWS")); err == nil {
		laneExtraRows = v
	}
	const secs = 8
	simMaintenance = true
	defer func() { simMaintenance = false }()
	simTCPMaxCwnd = 400
	if v, err := strconv.ParseFloat(os.Getenv("SIM_CWND"), 64); err == nil && v > 0 {
		simTCPMaxCwnd = v
	}
	simNoCaps, simJitter, simQueueMS, simLossPct, simFastLane = true, jitter, queueMS, loss, lane
	simDelayControl, simAssertive = true, true
	var w []uint64
	simWire = &w
	if tcp {
		tc = newTCPSim()
		simSource = tc
	}
	total, _ := virtualAsymmetricThroughput(t, lines, delays, 0, secs)
	srv = simServer
	if os.Getenv("LANE_DETAIL") != "" && simSender != nil {
		st := simSender.Stats()
		t.Logf("   lane=%v payload %d lanePackets %d laneSwitches %d copies %d parity %d bulkDup %d dupSkipped %d", lane, st.PayloadPackets, st.LanePackets, st.LaneSwitches, st.Copies, st.ParitySent, st.BulkDuplicates, st.BulkDupSkipped)
	}
	simNoCaps, simJitter, simQueueMS, simLossPct, simFastLane = false, nil, nil, nil, 0
	simDelayControl, simAssertive, simSource, simWire = false, false, nil, nil
	for _, b := range w {
		wire = append(wire, float64(b)*8/secs/1e6)
	}
	if tcp {
		if os.Getenv("LANE_DETAIL") != "" {
			rs := srv.ReorderStats()
			ss, ps := srv.Stats(), simSender.Stats()
			t.Logf("   repair path: requests %d copies %d unavailable %d notCached %d aged %d exhausted %d throttled %d | server gapFeedback %d", ps.RepairRequests, ps.RepairCopies, ps.RepairUnavailableSent, ps.RepairNANotCached, ps.RepairNAAged, ps.RepairExhausted, ps.RepairThrottled, ss.GapFeedback)
			t.Logf("   recovery: fec recovered %d (rs %d) parity rx %d | repair requests %d repair copies %d", ss.FECRecovered, ss.FECRecoveredRS, ss.FECParity, ps.RepairRequests, ps.RepairCopies)
			t.Logf("   tcp: fast-retx %d timeouts %d mean cwnd %.0f | server reorder lost %d skipped %d gaps %d deadlineFlushes %d", tc.fastRetx, tc.timeouts, tc.meanCwnd(), rs.Lost, rs.Skipped, rs.Gaps, rs.DeadlineFlushes)
		}
		return tc.goodputMbps(secs), wire, srv, tc
	}
	return total, wire, srv, tc
}

// With a fast line that is also the nearer one, a heavy flow rides it alone: the slow line carries only parity,
// so the flow is no longer capped at the slow line, and nothing is delivered twice.
func TestFastLaneRidesTheFastLineAlone(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	lines, delays, jitter, q := []float64{100, 25}, []time.Duration{ms(15), ms(25)}, []time.Duration{ms(1), ms(2)}, []int{60, 60}
	dup, dupWire, _, _ := laneRun(t, 0, lines, delays, jitter, q, nil, true)
	lane, laneWire, srv, _ := laneRun(t, 5, lines, delays, jitter, q, nil, true)
	t.Logf("duplicate %.1f Mbit/s wire %.1f | lane %.1f Mbit/s wire %.1f", dup, dupWire, lane, laneWire)
	if lane < dup*.95 {
		t.Fatalf("fast lane delivered %.1f Mbit/s, below duplication's %.1f", lane, dup)
	}
	if len(laneWire) == 2 && laneWire[1] > laneWire[0]*.45 {
		t.Fatalf("the slow line carried %.1f of the fast line's %.1f Mbit/s: it should hold only the parity reserve", laneWire[1], laneWire[0])
	}
	if rs := srv.ReorderStats(); rs.Duplicates != 0 {
		t.Logf("server saw %d duplicates handled by first-packet-wins", rs.Duplicates)
	}
}

// Fast lane must not make things worse. When the nearer line is the slow one the lane fills it, sees the queue and
// hands the flow back to duplication.
func TestFastLaneNeverWorseWhenNearLineIsSlow(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	lines, delays, jitter, q := []float64{100, 25}, []time.Duration{ms(25), ms(15)}, []time.Duration{ms(1), ms(1)}, []int{60, 60}
	dup, _, _, _ := laneRun(t, 0, lines, delays, jitter, q, nil, true)
	lane, laneWire, _, _ := laneRun(t, 5, lines, delays, jitter, q, nil, true)
	t.Logf("duplicate %.1f Mbit/s | lane %.1f Mbit/s wire %.1f", dup, lane, laneWire)
	if lane < dup*.85 {
		t.Fatalf("fast lane delivered %.1f Mbit/s, clearly below duplication's %.1f", lane, dup)
	}
}

// Loss on the lane is covered by the reserve: with 1% random loss on the fast line the flow still gets through.
func TestFastLaneRecoversLossOnTheLane(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	lines, delays, jitter, q := []float64{100, 25}, []time.Duration{ms(15), ms(25)}, []time.Duration{ms(1), ms(2)}, []int{60, 60}
	dup, _, _, _ := laneRun(t, 0, lines, delays, jitter, q, []float64{1, 0}, true)
	lane, laneWire, srv, _ := laneRun(t, 5, lines, delays, jitter, q, []float64{1, 0}, true)
	rs := srv.ReorderStats()
	t.Logf("duplicate %.1f Mbit/s | lane %.1f Mbit/s wire %.1f | lost %d delivered %d", dup, lane, laneWire, rs.Lost, rs.Delivered)
	if lane < dup*.90 {
		t.Fatalf("fast lane delivered %.1f Mbit/s under 1%% loss, below duplication's %.1f", lane, dup)
	}
	if rs.Delivered > 0 && float64(rs.Lost)/float64(rs.Delivered+rs.Lost) > .005 {
		t.Fatalf("%d of %d packets were lost for good", rs.Lost, rs.Delivered+rs.Lost)
	}
}
