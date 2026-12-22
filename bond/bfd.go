package bond

import (
	"fmt"
	"math"
	"time"
)

// Bidirectional forwarding detection. Every ready path exchanges a small BFD frame
// each bfdInterval. A path is Up only while this end hears the peer within
// bfdMultiplier intervals AND the peer reports hearing us, so a one-way failure is
// detected by both ends in about 300 ms instead of waiting for the probe timeout.
// After any failure the path must stay healthy for its hold-down (see bfdHold) before it carries bulk
// again, which damps flapping. Peers that never send BFD keep the older silence timer.

const (
	bfdInterval   = 50 * time.Millisecond
	bfdMultiplier = 3
	// The detect time is bfdMultiplier x bfdInterval (150 ms) on a calm line. It widens to 1.5x the
	// longest gap the line itself produced recently (see gapPeak), up to bfdDetectMax, so a hotspot
	// or satellite line whose frames stall for 100 ms now and then is not declared down each time.
	bfdDetectMin = bfdMultiplier * bfdInterval
	bfdDetectMax = 500 * time.Millisecond
	// bfdStallGraceMax bounds how long a stall of this process can excuse silence: a line silent this long is down
	// whatever the loop was doing, so a loop that keeps stalling can never hide a dead line.
	bfdStallGraceMax = 2 * time.Second
	// gapPeakHalfLife is how fast the remembered longest gap fades.
	gapPeakHalfLife = 5 * time.Second
	// slowPeakHalfLife is the slow memory of the longest gap, kept for the status. Detection does not use it:
	// a path is declared down as soon as it has been silent too long, so a real failure is never waited out.
	slowPeakHalfLife = 5 * time.Minute
	// blipMax: a path that was declared down and is heard again within this long had a blip, not an outage.
	blipMax = time.Second
	// Hold-down after a failure: short the first time, doubling for each further failure
	// within bfdFlapWindow, so a flapping line is kept out longer but one blip is not. Every
	// packet is also copied onto the other line, so letting a recovering line back early
	// costs only copies, never delivery.
	bfdHoldMin    = 250 * time.Millisecond
	bfdHoldMax    = 4 * time.Second
	// bfdFlapWindow is how close together two failures must be to count as flapping. It is twice the longest hold-down:
	// a line that fails again within a couple of hold-downs is unstable and is kept out longer, but one that stalls every
	// 5-15 s (a bursty uplink, measured 2026-12-20: five failures in 45 s, none of them an outage) is not flapping. With
	// the old 30 s window those kept escalating to the 4 s cap and the line sat out about 40% of the time while it
	// carried traffic and answered pings.
	bfdFlapWindow = 2 * bfdHoldMax
	bfdPayload    = 8
)

type bfdState struct {
	seen      bool // the peer has sent BFD at least once
	rx        time.Time
	peerHears bool
	up        bool
	failed    bool // has been down since the session began: hold-down applies
	goodSince time.Time
	lastTx    time.Time
	// flap accounting, reported in the status
	downs, ups uint64
	flaps      int // failures within bfdFlapWindow of each other
	lastDown   time.Time
	cause      string // why the last failure was declared
}

// hold is how long the path must stay healthy before it is trusted again.
func (b *bfdState) hold() time.Duration {
	h := bfdHoldMin
	for i := 1; i < b.flaps && h < bfdHoldMax; i++ {
		h *= 2
	}
	if h > bfdHoldMax {
		h = bfdHoldMax
	}
	return h
}

func (b *bfdState) hears(now time.Time) bool {
	return b.seen && now.Sub(b.rx) < bfdMultiplier*bfdInterval
}

// touch records an authenticated frame from the peer on the path and the gap since the previous
// one, which is the line's own evidence of how long a healthy stall can last. It reports a stall: the
// path went quiet for at least the calm detect time, was not declared down for it, and has now resumed.
func (p *receivePath) touch(now time.Time) (stalled bool) {
	if !p.last.IsZero() {
		if gap := now.Sub(p.last); gap > 0 && gap < 2*time.Second {
			if gap >= p.fadedGapPeak(now) {
				p.gapPeak, p.gapPeakAt = gap, now
			}
			if gap >= p.fadedSlowPeak(now) {
				p.slowPeak, p.slowPeakAt = gap, now
			}
			stalled = gap >= bfdDetectMin && p.bfd.up
		}
	}
	p.last = now
	return stalled
}

// fadedSlowPeak is the slowly fading longest gap.
func (p *receivePath) fadedSlowPeak(now time.Time) time.Duration {
	if p.slowPeak <= 0 {
		return 0
	}
	if age := now.Sub(p.slowPeakAt); age > 0 {
		return time.Duration(float64(p.slowPeak) * math.Exp2(-float64(age)/float64(slowPeakHalfLife)))
	}
	return p.slowPeak
}

// fadedGapPeak is the remembered longest gap after fading.
func (p *receivePath) fadedGapPeak(now time.Time) time.Duration {
	if p.gapPeak <= 0 {
		return 0
	}
	age := now.Sub(p.gapPeakAt)
	if age <= 0 {
		return p.gapPeak
	}
	return time.Duration(float64(p.gapPeak) * math.Exp2(-float64(age)/float64(gapPeakHalfLife)))
}

// noteRun is the stall check. The packet loop reaches the receiver many times a second, so a gap longer than the BFD
// detect time between two visits means this process did not run (a long GC pause, scheduler starvation, a stalled host),
// and any line then looks silent although the frames are sitting in the socket buffer. Silence is therefore measured from
// the moment the loop resumed (see bfdHears): a line is declared down only when its replies are missing AND this side was
// running to hear them. A real failure is still found one detect time after the loop resumes.
func (r *Receiver) noteRun(now time.Time) {
	last := r.lastRun
	r.lastRun = now
	if last.IsZero() || !now.After(last) {
		return
	}
	gap := now.Sub(last)
	if gap < bfdDetectMin {
		return
	}
	r.stallResume = now
	for _, p := range r.paths {
		p.stallResume = now
	}
	r.stats.LoopStalls++
	if ms := float64(gap) / float64(time.Millisecond); ms > r.stats.LoopStallMaxMS {
		r.stats.LoopStallMaxMS = ms
	}
	if r.outages != nil {
		r.outages.Record(now, -1, OutageProcessStall, "", gap)
	}
	if r.lineLog != nil {
		r.lineLog(fmt.Sprintf("process stall %.0f ms", float64(gap)/float64(time.Millisecond)))
	}
}

// stalledRecently reports whether the loop resumed from a stall of its own within d.
func (r *Receiver) stalledRecently(now time.Time, d time.Duration) bool {
	return !r.stallResume.IsZero() && now.Sub(r.stallResume) < d
}

// bfdLimit is how long the path may be silent before it counts as not heard.
func (p *receivePath) bfdLimit(now time.Time) time.Duration {
	limit := p.fadedGapPeak(now) * 3 / 2
	if limit < bfdDetectMin {
		limit = bfdDetectMin
	}
	if limit > bfdDetectMax {
		limit = bfdDetectMax
	}
	return limit
}

// bfdHears reports whether this end has heard the peer within the detect time. Any authenticated
// frame from the peer on the path counts, not only a BFD frame: a loaded or lossy line can eat
// several BFD frames in a row (or hold them in a queue behind bulk) while data, probes and feedback
// keep arriving, and declaring that line down throws away a working path. A line that really
// stopped delivers nothing at all, so it is still detected within the detect time.
func (p *receivePath) bfdHears(now time.Time) bool {
	if !p.bfd.seen {
		return false
	}
	latest := p.bfd.rx
	if p.last.After(latest) {
		latest = p.last
	}
	if p.stallResume.After(latest) && now.Sub(latest) < bfdStallGraceMax {
		latest = p.stallResume
	}
	return now.Sub(latest) < p.bfdLimit(now)
}

// bfdReceived records a BFD frame from the peer.
func (r *Receiver) bfdReceived(p *receivePath, payload []byte, now time.Time) {
	p.bfd.seen, p.bfd.rx = true, now
	p.bfd.peerHears = payload[0]&1 != 0
	p.fastReceived(payload)
	r.stats.BFDReceived++
	r.bfdEvaluate(p, now)
}

// bfdEvaluate updates the path's Up/Down state from both directions.
func (r *Receiver) bfdEvaluate(p *receivePath, now time.Time) {
	b := &p.bfd
	if !b.seen {
		return
	}
	both := p.bfdHears(now) && b.peerHears
	wentDown, cameUp := false, false
	switch {
	case !both:
		if b.up {
			wentDown = true
			r.stats.BFDDown++
			b.failed = true
			b.downs++
			b.cause = "peer_not_hearing_us"
			if !p.bfdHears(now) {
				b.cause = "silence"
			}
			if b.cause == "peer_not_hearing_us" && r.stalledRecently(now, time.Second) {
				// The peer stopped hearing us because this process did not run; that is not the line flapping, so
				// it does not lengthen the hold-down.
				b.cause = "local_stall"
			} else {
				if now.Sub(b.lastDown) > bfdFlapWindow {
					b.flaps = 0
				}
				b.flaps++
			}
			b.lastDown = now
		}
		b.up, b.goodSince = false, time.Time{}
	case b.up:
	default:
		if b.goodSince.IsZero() {
			b.goodSince = now
		}
		if !b.failed || now.Sub(b.goodSince) >= b.hold() {
			b.up = true
			b.ups++
			r.stats.BFDUp++
			cameUp = true
		}
	}
	if wentDown {
		r.noteLine(p, now, OutageLinkDown, b.cause, 0)
	} else if cameUp && !b.lastDown.IsZero() { // a recovery, not the first exchange
		if now.Sub(b.lastDown) <= blipMax {
			r.stats.PathStalls++
		}
		r.noteLine(p, now, OutageLinkUp, "", now.Sub(b.lastDown))
	}
}

// bfdSend sends the path's BFD frame when one is due.
func (r *Receiver) bfdSend(p *receivePath, now time.Time, out *ReceiveResult) error {
	if now.Sub(p.bfd.lastTx) < bfdInterval {
		return nil
	}
	p.bfd.lastTx = now
	r.bfdEvaluate(p, now)
	var body [bfdPayload]byte
	if p.bfdHears(now) {
		body[0] = 1
	}
	body[1] = bfdMultiplier
	body[2] = byte(bfdInterval / time.Millisecond)
	if r.fast != nil {
		body[3] = byte(r.fast.cfg.Interval / fastUnit) // advertises fast supervision to the peer
		if p.fast != nil && p.fast.fastHears.Load() {
			body[0] |= fastHearsBit
		}
	}
	r.stats.BFDSent++
	return r.write(BFD, body[:], p.local, p.endpoint, out)
}

// bfdDown reports a BFD-managed path that is not Up.
// A session still negotiating (never been up) is not a failure.
func (p *receivePath) bfdDown() bool { return p.bfd.seen && !p.bfd.up && p.bfd.failed }

// bfdStatus is the per-path BFD view for the status document.
func (p *receivePath) bfdStatus(now time.Time) map[string]any {
	b := &p.bfd
	state := "off"
	switch {
	case !b.seen:
	case b.up:
		state = "up"
	case b.failed:
		state = "down"
	default:
		state = "negotiating"
	}
	out := map[string]any{"state": state, "downs": b.downs, "ups": b.ups, "peer_hears_us": b.peerHears,
		"detect_ms": int(p.bfdLimit(now) / time.Millisecond)}
	if b.seen {
		out["rx_age_ms"] = float64(now.Sub(b.rx)) / float64(time.Millisecond)
	}
	if !b.lastDown.IsZero() {
		out["last_down_s_ago"] = now.Sub(b.lastDown).Seconds()
		out["last_cause"] = b.cause
	}
	if p.fast != nil && p.fast.peerIv.Load() > 0 {
		out["fast_risk"] = p.fast.risk.Load()
		out["fast_risk_events"] = p.fast.downs.Load()
		out["fast_interval_us"] = p.fast.peerIv.Load() / int64(time.Microsecond)
	}
	return out
}
