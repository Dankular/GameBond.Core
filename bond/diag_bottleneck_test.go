package bond

import (
	"os"
	"testing"
	"time"
)

type diagCase struct {
	name      string
	lines     []float64
	delays    []time.Duration
	jitter    []time.Duration
	queueMS   []int
	stripe    float64
	noCaps    bool
	delayCtl  bool
	assertive bool
}

// TestDiagTCPDuplication runs a TCP-like flow over the same lines. A constant-rate source cannot show a transport
// collapsing on loss and reordering; this can. Logs only. DIAG_CASE=<prefix> runs one case.
func TestDiagTCPDuplication(t *testing.T) {
	only := os.Getenv("DIAG_CASE")
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	d := []time.Duration{ms(25), ms(15)}
	j := []time.Duration{ms(8), ms(1)}
	q := []int{60, 150}
	loss := []float64{0, 1}
	cases := []diagCase{
		{name: "t1 TCP fast 100 alone", lines: []float64{100}, delays: d[:1], jitter: j[:1], queueMS: q[:1]},
		{name: "t2 TCP slow 25 alone, 1% loss", lines: []float64{25}, delays: d[1:], jitter: j[1:], queueMS: q[1:]},
		{name: "t3 TCP dup 100+25, 1% loss on slow", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: q},
		{name: "t4 TCP dup 100+25, Starlink 250 ms buffer", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: []int{250, 150}},
		{name: "t5 TCP dup 30+25 (both slow lines)", lines: []float64{30, 25}, delays: d, jitter: j, queueMS: []int{250, 150}},
		{name: "t6 TCP 30 alone (Starlink slow)", lines: []float64{30}, delays: d[:1], jitter: j[:1], queueMS: []int{250}},
	}
	for _, c := range cases {
		if only != "" && only != c.name[:2] {
			continue
		}
		simJitter, simNoCaps, simQueueMS = c.jitter, true, c.queueMS
		simDelayControl, simAssertive = true, true
		if len(c.lines) == 2 {
			simLossPct = loss
		} else if c.name[:2] == "t2" {
			simLossPct = loss[1:]
		}
		tcp := newTCPSim()
		n := 0
		tcp.trace = func(s string) {
			if n++; n <= 14 && os.Getenv("DIAG_TRACE") != "" {
				t.Log(s)
			}
		}
		simSource = tcp
		var wire []uint64
		simWire = &wire
		const secs = 10
		var lastS *Sender
		var lastNow time.Time
		simObserve = func(now time.Time, s *Sender, _ time.Duration) { lastS, lastNow = s, now }
		virtualAsymmetricThroughput(t, c.lines, c.delays, 0, secs)
		simObserve = nil
		w := make([]float64, len(wire))
		for i, b := range wire {
			w[i] = float64(b) * 8 / secs / 1e6
		}
		if os.Getenv("DIAG_DETAIL") != "" && lastS != nil {
			for _, p := range lastS.Paths(lastNow) {
				b := p.Budget
				t.Logf("   path %d budget: rate %.1f Mbit/s delivery %.1f srtt %.0f ms min %.0f queue_delay %.0f ms | backoffs %v delay_backoffs %v increases %v | startup %v app_limited %v window_pressure %.2f loss %.3f",
					p.Local, b["rate_mbps"], b["delivery_rate_mbps"], b["srtt_ms"], b["min_rtt_ms"], b["queue_delay_ms"], b["backoffs"], b["delay_backoffs"], b["rate_increases"], b["startup"], b["app_limited"], b["window_pressure_ratio"], b["settled_loss_ratio"])
			}
			rs, st := simServer.ReorderStats(), simServer.Stats()
			t.Logf("   server reorder: %+v", rs)
			t.Logf("   server: dataReordered %d dup-first %d", st.DataReordered, st.DataReorderedOver5ms)
		}
		t.Logf("%-38s TCP goodput %6.1f Mbit/s | mean cwnd %6.0f  fast-retx %d  timeouts %d | sent %d delivered %d una %d rcvNext %d ooo %d | offered per line %.1f", c.name, tcp.goodputMbps(secs), tcp.meanCwnd(), tcp.fastRetx, tcp.timeouts, tcp.sentSegs, tcp.delivers, tcp.una, tcp.rcvNext, len(tcp.ooo), w)
		simJitter, simNoCaps, simQueueMS, simLossPct = nil, false, nil, nil
		simDelayControl, simAssertive, simSource, simWire = false, false, nil, nil
	}
}

// TestDiagDuplicationBottleneck is a diagnostic, not a gate: it logs what the bond delivers on a fast line
// (Starlink-like) paired with a slow one (phone-line-like), with every packet duplicated, under the live
// clients' settings (capacities unknown, delay control on, finite line buffers). It asserts nothing.
// DIAG_CASE=<two-character prefix> runs one case.
func TestDiagDuplicationBottleneck(t *testing.T) {
	only := os.Getenv("DIAG_CASE")
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	d := []time.Duration{ms(25), ms(15)}
	j := []time.Duration{ms(8), ms(1)}
	q := []int{60, 150} // satellite terminal and DSL modem buffers, ms of line rate
	cases := []diagCase{
		{name: "a1 fast 100 alone, live-like", lines: []float64{100}, delays: d[:1], jitter: j[:1], queueMS: q[:1], noCaps: true, delayCtl: true, assertive: true},
		{name: "b1 slow 25 alone, live-like", lines: []float64{25}, delays: d[1:], jitter: j[1:], queueMS: q[1:], noCaps: true, delayCtl: true, assertive: true},
		{name: "c1 dup 100+25, no delay control", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: q, noCaps: true},
		{name: "d1 dup 100+25, delay ctl (client-like)", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: q, noCaps: true, delayCtl: true},
		{name: "e1 dup 100+25, assertive (exit-like)", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: q, noCaps: true, delayCtl: true, assertive: true},
		{name: "f1 striped, assertive, 100+25", lines: []float64{100, 25}, delays: d, jitter: j, queueMS: q, noCaps: true, delayCtl: true, assertive: true, stripe: 1},
	}
	for _, c := range cases {
		if only != "" && only != c.name[:2] {
			continue
		}
		simJitter, simNoCaps, simQueueMS = c.jitter, c.noCaps, c.queueMS
		simDelayControl, simAssertive = c.delayCtl, c.assertive
		var buckets []uint64
		simBuckets = &buckets
		var wire []uint64
		simWire = &wire
		const secs = 8
		virtualAsymmetricThroughput(t, c.lines, c.delays, c.stripe, secs)
		st := summariseBuckets(buckets)
		w := make([]float64, len(wire))
		for i, b := range wire {
			w[i] = float64(b) * 8 / secs / 1e6
		}
		t.Logf("%-42s goodput mean %5.1f  worst5%% %5.1f  stalled %d s | offered per line %.1f Mbit/s", c.name, st.mean, st.worst5pct, st.stalled, w)
		simJitter, simNoCaps, simQueueMS, simDelayControl, simAssertive, simBuckets, simWire = nil, false, nil, false, false, nil, nil
	}
}
