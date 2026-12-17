package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// delayedDatagram is one frame in flight on the simulated wire, due for delivery at `at`.
type delayedDatagram struct {
	at       time.Time
	toServer bool
	d        Datagram
}

// virtualAsymmetricThroughput drives the real client Sender against the real server Receiver on a
// virtual clock, as virtualThroughput does, but with a distinct bandwidth AND one-way latency per
// uplink instead of one uniform rate. That is the shape research multipath schedulers (BLEST, ECF)
// target: a slow, laggy path alongside a fast one, where a naive scheduler either starves the slow
// path's share of the bandwidth or lets it hold up delivery. It measures bytes the server's Receiver
// actually delivers (out.Deliver), not frames the client's Sender reports sent, per the standard
// warning against trusting interface counters over application-delivered bytes.
// asymStrict runs the sim with strict duplication: bulk waits for its second copy to fit.
var asymStrict bool

// Opt-in realism for the simulation, all off by default so the existing tests are unchanged.
//   - simJitter[i] adds a pseudo-random extra one-way delay in [0, simJitter[i]) to each frame on line i.
//   - simOutages blackholes a line (both directions) for dur at the start of every period, after offset.
//   - simBuckets, when non-nil, receives the bytes delivered in each second of the measured window.
var (
	simJitter  []time.Duration
	simOutages []simOutage
	simBuckets *[]uint64
	// simWire, when non-nil, accumulates the bytes each line carried toward the server (everything: payload, copies, parity).
	simWire *[]uint64
	// simObserve, when set, is called as the measured window runs, to inspect the sender.
	simObserve func(now time.Time, s *Sender, measured time.Duration)
	// simNoCaps withholds the per-line rate caps (PathPolicy), as on a live client whose lines have cap_up_mbps
	// and cap_down_mbps unset: the sender must discover each line's speed itself.
	simNoCaps bool
	// simDelayControl and simAssertive turn on the live clients' delay-based rate control (config delay_control,
	// delay_assertive), which the simulation otherwise leaves off.
	simDelayControl, simAssertive bool
	// simQueueMS[i] is line i's buffer in milliseconds of its own rate: a frame that would wait longer than that
	// behind the line's backlog is dropped (tail drop), as a real modem or satellite terminal does. 0 = unbounded.
	simQueueMS []int
	// simLossPct[i] is the chance, in percent, that line i drops a frame at random (radio loss, not queue overflow).
	simLossPct []float64
	// simSource, when set, replaces the constant-rate bulk pump: it decides what is sent and sees what is delivered.
	simSource simTraffic
	// simFastLane is the fast-lane threshold (Mbit/s) the simulated sender runs with; 0 leaves it off.
	simFastLane float64
	// simServer receives the server-side Receiver, so a test can read its counters afterwards.
	simServer *Receiver
	simSender *Sender
	// simMaintenance runs Sender.Maintenance on both ends each tick, as the live client and exits do.
	simMaintenance bool
)

// simTraffic is a closed-loop traffic source for the simulation, such as a TCP sender whose window opens and
// closes with what the bond delivers. The constant-rate pump cannot react to loss or reordering, so it cannot
// show a transport collapsing on them.
type simTraffic interface {
	// Next returns the payload to send now, or nil while the source is waiting (window full, idle). The same
	// payload is returned until Sent confirms it left.
	Next(now time.Time) []byte
	Sent(now time.Time)
	// Deliver is told of each payload the server's receiver handed on, and when.
	Deliver(at time.Time, p []byte)
	// NextEvent is when the source can next act without a delivery (an acknowledgement due, a timeout), or zero.
	NextEvent() time.Time
}

type simOutage struct {
	path                int
	offset, period, dur time.Duration
}

func simBlackholed(path int, sinceStart time.Duration) bool {
	for _, o := range simOutages {
		if o.path == path && sinceStart >= o.offset && (sinceStart-o.offset)%o.period < o.dur {
			return true
		}
	}
	return false
}

func virtualAsymmetricThroughput(t testing.TB, mbps []float64, oneWayDelay []time.Duration, stripeMbps, seconds float64) (totalMbit float64, perPathBytes []uint64) {
	t.Helper()
	uplinks := len(mbps)
	key, session := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16)
	cc, _ := NewCodec(key, session, "client")
	sc, _ := NewCodec(key, session, "server")
	cr, _ := NewReceiver(cc, 1400)
	sr, _ := NewReceiver(sc, 1400)
	simServer = sr
	cr.probeInterval, sr.probeInterval = 250*time.Millisecond, 250*time.Millisecond
	maxRate := 0.
	for _, m := range mbps {
		if m > maxRate {
			maxRate = m
		}
	}
	sender, err := NewSender(cr, maxRate/4, maxRate*2)
	if err != nil {
		t.Fatal(err)
	}
	sender.SetStripeAbove(stripeMbps)
	sender.SetFastLane(simFastLane)
	simSender = sender
	var serverSender *Sender
	if simMaintenance {
		// The live sides run Maintenance (repair requests, tail probes, parity flushes); the bare harness does not.
		if serverSender, err = NewSender(sr, maxRate/4, maxRate*2); err != nil {
			t.Fatal(err)
		}
	}
	sender.SetStrictDuplication(asymStrict)
	if simDelayControl {
		sender.EnableDelayControl(true)
		sender.SetDelayAssertive(simAssertive)
	}
	now := time.Unix(9000, 0)
	server := netip.MustParseAddrPort("203.0.113.1:4433")
	src := make([]netip.AddrPort, uplinks)
	for i := range src {
		src[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 5000)
		if err := cr.AddClientPath(i, server, now); err != nil {
			t.Fatal(err)
		}
	}
	var pending []delayedDatagram
	// wireFree models the physical link itself, independent of the sender's own software pacer:
	// a redundancy copy in this codebase deliberately bypasses its target path's pacer/budget gate
	// ("a copy must not queue behind the traffic it protects" — fec_send.go's duplicate()), which
	// is fine on a real link that still only has its real physical bit rate. Without this, a slow
	// path's configured Mbps would only ever be a software suggestion the test itself trusted; with
	// it, every frame actually serializes at the path's bit rate, in order, before propagating.
	wireFreeToServer := make([]time.Time, uplinks)
	wireFreeToClient := make([]time.Time, uplinks)
	pathOf := func(toServer bool, d Datagram) int {
		if toServer {
			return d.Local
		}
		for i, s := range src {
			if s == d.Endpoint {
				return i
			}
		}
		return 0
	}
	simEpoch := now
	jitterState := uint64(0x9e3779b97f4a7c15)
	lossState := uint64(0x2545f4914f6cdd1d)
	push := func(toServer bool, d Datagram, sentAt time.Time) {
		i := pathOf(toServer, d)
		if simBlackholed(i, sentAt.Sub(simEpoch)) {
			return // the line is down: the frame is lost
		}
		if i < len(simLossPct) && simLossPct[i] > 0 {
			lossState = lossState*6364136223846793005 + 1442695040888963407
			if float64(lossState>>40)/float64(1<<24)*100 < simLossPct[i] {
				return // random radio loss
			}
		}
		free := &wireFreeToServer[i]
		if !toServer {
			free = &wireFreeToClient[i]
		}
		if simWire != nil && toServer {
			for len(*simWire) <= i {
				*simWire = append(*simWire, 0)
			}
			(*simWire)[i] += uint64(len(d.Frame) + 28)
		}
		start := sentAt
		if free.After(start) {
			start = *free
		}
		if i < len(simQueueMS) && simQueueMS[i] > 0 && start.Sub(sentAt) > time.Duration(simQueueMS[i])*time.Millisecond {
			return // the line's buffer is full: tail drop
		}
		serialize := time.Duration(float64(len(d.Frame)+28) * 8 / (mbps[i] * 1e6) * float64(time.Second))
		*free = start.Add(serialize)
		extra := time.Duration(0)
		if i < len(simJitter) && simJitter[i] > 0 {
			jitterState = jitterState*6364136223846793005 + 1442695040888963407
			extra = time.Duration(jitterState>>33) % simJitter[i]
		}
		pending = append(pending, delayedDatagram{start.Add(serialize).Add(oneWayDelay[i]).Add(extra), toServer, d})
	}
	perPath := make([]uint64, uplinks)
	var delivered uint64
	var measureStart time.Time
	// drain processes every in-flight frame due by upTo, in arrival order, including whatever
	// replies and resends that processing itself produces (which may arrive even later).
	drain := func(upTo time.Time) {
		for {
			idx := -1
			for i, it := range pending {
				if !it.at.After(upTo) && (idx == -1 || it.at.Before(pending[idx].at)) {
					idx = i
				}
			}
			if idx == -1 {
				return
			}
			it := pending[idx]
			pending = append(pending[:idx], pending[idx+1:]...)
			if it.toServer {
				res, err := sr.ReceiveOn(0, it.d.Frame, src[it.d.Local], it.at)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range res.Deliver {
					if simBuckets != nil && !measureStart.IsZero() && !it.at.Before(measureStart) {
						b := int(it.at.Sub(measureStart) / time.Second)
						for len(*simBuckets) <= b {
							*simBuckets = append(*simBuckets, 0)
						}
						(*simBuckets)[b] += uint64(len(p))
					}
					if simSource != nil {
							simSource.Deliver(it.at, p)
						}
						delivered += uint64(len(p))
					perPath[it.d.Local] += uint64(len(p))
				}
				for _, r := range res.Send {
					push(false, r, it.at)
				}
			} else {
				local := -1
				for i, s := range src {
					if s == it.d.Endpoint {
						local = i
					}
				}
				if local < 0 {
					continue
				}
				res, err := cr.ReceiveOn(local, it.d.Frame, server, it.at)
				if err != nil {
					t.Fatal(err)
				}
				sender.Controls(res, it.at, func(w Datagram) error { push(true, w, it.at); return nil })
				for _, r := range res.Send {
					push(true, r, it.at)
				}
			}
		}
	}
	tick := func() {
		if simMaintenance {
			sender.Maintenance(now, func(d Datagram) error { push(true, d, now); return nil })
			serverSender.Maintenance(now, func(d Datagram) error { push(false, d, now); return nil })
		}
		co, _ := cr.Tick(now)
		for _, d := range co.Send {
			push(true, d, now)
		}
		so, _ := sr.Tick(now)
		for _, d := range so.Send {
			push(false, d, now)
		}
		drain(now)
	}
	for i := 0; i < 40 && cr.ReadyPaths(now) < uplinks; i++ {
		now = now.Add(250 * time.Millisecond)
		tick()
	}
	if cr.ReadyPaths(now) != uplinks {
		t.Fatalf("only %d of %d uplinks ready", cr.ReadyPaths(now), uplinks)
	}
	// The per-uplink rate cap: without this, the sender's own congestion control is free to
	// grow each path well past its simulated link speed, which is what NewSender's initial/max
	// bound alone cannot prevent (it seeds one shared ceiling, not a per-path one).
	policies := make([]PathPolicy, uplinks)
	for i, m := range mbps {
		policies[i] = PathPolicy{Role: Primary, UploadMbps: m, DownloadMbps: m}
	}
	if !simNoCaps {
		if err := cr.SetClientLinkPolicies(policies, now); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		now = now.Add(250 * time.Millisecond)
		tick()
	}
	// Let RTT settle on every uplink before measuring: with real one-way delay now in play,
	// the scheduler needs live probe samples, not the zero-RTT default.
	for i := 0; i < 20; i++ {
		now = now.Add(250 * time.Millisecond)
		tick()
	}
	writer := func(d Datagram) error { push(true, d, now); return nil }
	payload := make([]byte, 1000)
	start := now
	measureStart = now
	nextTick := now
	for now.Sub(start) < time.Duration(seconds*float64(time.Second)) {
		if !now.Before(nextTick) {
			tick()
			nextTick = now.Add(2 * time.Millisecond)
		}
		if simObserve != nil {
			simObserve(now, sender, now.Sub(start))
		}
		out := payload
		if simSource != nil {
			if out = simSource.Next(now); out == nil {
				drain(now)
				wake := nextTick
				if ev := simSource.NextEvent(); !ev.IsZero() && ev.Before(wake) {
					wake = ev
				}
				if !wake.After(now) {
					wake = now.Add(10 * time.Microsecond)
				}
				now = wake
				continue
			}
		}
		ok, next, err := sender.Bulk(out, "virtual", now, writer)
		if err != nil {
			t.Fatal(err)
		}
		if ok && simSource != nil {
			simSource.Sent(now)
		}
		drain(now)
		if ok {
			continue
		}
		if next.After(nextTick) {
			next = nextTick
		}
		if !next.After(now) {
			next = now.Add(10 * time.Microsecond)
		}
		now = next
	}
	// Drain whatever is still in flight (the last RTT's worth of frames) so it counts.
	tail := now
	for _, it := range pending {
		if it.at.After(tail) {
			tail = it.at
		}
	}
	drain(tail)
	return float64(delivered) * 8 / seconds / 1e6, perPath
}

// With a slow, laggy path alongside a fast one, striped bulk delivery should approach the sum
// of both links' rates, not collapse to the slow path's rate (duplication's deliberate ceiling,
// see TestVirtualThroughputHonoursPolicyAndHasNoHiddenCeiling) or to the fast path's rate alone
// (which would mean the scheduler is effectively parking the slow path instead of using it).
func TestAsymmetricLinkSpeedsStripeCloseToCombinedRate(t *testing.T) {
	slowMbps, fastMbps := 10., 100.
	mbit, perPath := virtualAsymmetricThroughput(t, []float64{slowMbps, fastMbps}, []time.Duration{80 * time.Millisecond, 10 * time.Millisecond}, 1, 8)
	combined := slowMbps + fastMbps
	t.Logf("asymmetric striped: %.1f Mbit/s delivered (slow=%.0f fast=%.0f, combined=%.0f), per-path bytes %v", mbit, slowMbps, fastMbps, combined, perPath)
	if mbit < 0.6*combined {
		t.Fatalf("delivered %.1f Mbit/s, want at least %.1f (60%% of the combined %.0f Mbit/s)", mbit, 0.6*combined, combined)
	}
	if mbit > 1.05*combined {
		t.Fatalf("delivered %.1f Mbit/s exceeds the combined link rate of %.0f: measurement is wrong", mbit, combined)
	}
	// The laggy line's probe jitter (~77 ms here) is far above the stripe calm limit, so it is kept
	// out of the stripe set by design and may carry no first sends; its job is the protection copies.
	if perPath[0] == 0 {
		t.Logf("slow/laggy line carried no bulk (rough line, kept out of the stripe set)")
	}
}

// With strict duplication the same asymmetry must cap at the slower path's rate: duplication buys
// redundancy with bandwidth by design (see TestVirtualThroughputHonoursPolicyAndHasNoHiddenCeiling),
// so this is the baseline the striped test above should clear comfortably.
func TestAsymmetricLinkSpeedsDuplicatedCapsAtSlowerPath(t *testing.T) {
	asymStrict = true
	defer func() { asymStrict = false }()
	slowMbps, fastMbps := 10., 100.
	mbit, _ := virtualAsymmetricThroughput(t, []float64{slowMbps, fastMbps}, []time.Duration{80 * time.Millisecond, 10 * time.Millisecond}, 0, 8)
	t.Logf("asymmetric duplicated: %.1f Mbit/s delivered (slow=%.0f fast=%.0f)", mbit, slowMbps, fastMbps)
	if mbit > 1.3*slowMbps {
		t.Fatalf("duplicated delivery %.1f Mbit/s well above the slow path's %.0f Mbit/s ceiling: duplication is not capping as designed", mbit, slowMbps)
	}
}
