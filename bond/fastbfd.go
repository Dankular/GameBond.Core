package bond

import (
	"context"
	"math"
	"runtime"
	"sync/atomic"
	"time"
)

// Fast link supervision. The normal BFD (bfd.go) decides a path is down after 150 ms or more, and the protocol
// loop that drives it wakes about once a millisecond. This is a second, much quicker tier for the traffic that
// cannot wait for that: every ready path exchanges a BFD frame each FastBFD.Interval (sub-millisecond is allowed)
// from a dedicated thread (RunFast), and a path that has been silent for a few intervals is flagged "at risk".
//
// At risk is a soft signal. It makes the sender copy every packet onto a healthy path and stop striping onto
// the quiet one (Sender.atRisk), so a false alarm costs one extra copy and never a failover. It never marks a
// path down: that stays with the slow BFD, the ack-stall detector and the suspect timer.
//
// Compatibility: the frame is the ordinary BFD frame (8 bytes). Byte 3 carries the sender's fast interval in
// 100 us units (0 = not fast) and bit 1 of byte 0 says "I heard you within my fast limit". An old peer ignores
// both. Fast frames are sent on a path only when both ends have the feature on, so a peer that never enabled it
// (a small exit that should not take the load) is never sent a fast stream.

const (
	fastUnit        = 100 * time.Microsecond
	fastMinInterval = 200 * time.Microsecond
	fastMaxInterval = 255 * fastUnit
	// fastLimitCap bounds how wide the adaptive limit may grow: past this the slow tiers decide.
	fastLimitCap = 50 * time.Millisecond
	// fastHearsBit is bit 1 of BFD byte 0: the sender heard the receiver within its fast limit.
	fastHearsBit = 2
)

// FastBFD configures fast supervision. The zero value is off.
type FastBFD struct {
	// Interval between fast frames on each path: 200 us to 25.5 ms.
	Interval time.Duration
	// Multiplier is how many intervals of silence make a path at risk (default 4, minimum 2).
	Multiplier int
}

// fastPath is the state shared between the protocol loop (which records arrivals and publishes) and the fast
// monitor thread (which sends frames and judges silence). Everything crossing the two is atomic.
type fastPath struct {
	local int

	rx       atomic.Int64  // ns since origin of the last authenticated frame on the path
	gapMean   atomic.Uint64 // float64 bits, seconds
	gapDev    atomic.Uint64
	peerIv    atomic.Int64 // ns; 0 = the peer is not running fast supervision
	peerHears atomic.Bool  // the peer says it heard us within its fast limit
	slowHears atomic.Bool  // the slow BFD hears the peer (published each tick by the loop)
	fastHears atomic.Bool  // this end heard the peer within the fast limit (published by the monitor)
	risk      atomic.Bool

	// monitor-only
	lastTx    int64
	goodSince int64
	downs     atomic.Uint64
}

type fastState struct {
	cfg    FastBFD
	origin time.Time
	paths  atomic.Pointer[[]*fastPath]
	sendTo atomic.Pointer[[]fastTarget]
}

type fastTarget struct {
	fp *fastPath
	dg Datagram
}

// EnableFastBFD turns fast supervision on. origin is a reading of the clock RunFast will use.
func (r *Receiver) EnableFastBFD(cfg FastBFD, origin time.Time) error {
	if cfg.Interval < fastMinInterval || cfg.Interval > fastMaxInterval {
		return ErrFrame
	}
	if cfg.Multiplier == 0 {
		cfg.Multiplier = 4
	}
	if cfg.Multiplier < 2 {
		return ErrFrame
	}
	cfg.Interval = cfg.Interval / fastUnit * fastUnit
	r.fast = &fastState{cfg: cfg, origin: origin}
	return nil
}

func (f *fastPath) noteRx(origin, now time.Time) {
	t := int64(now.Sub(origin))
	if t <= 0 {
		t = 1
	}
	prev := f.rx.Swap(t)
	if prev <= 0 || t <= prev {
		return
	}
	gap := time.Duration(t - prev)
	if gap > fastLimitCap {
		gap = fastLimitCap
	}
	g := gap.Seconds()
	mean := math.Float64frombits(f.gapMean.Load())
	dev := math.Float64frombits(f.gapDev.Load())
	if mean == 0 {
		mean = g
	}
	dev += (math.Abs(g-mean) - dev) / 8
	mean += (g - mean) / 16
	f.gapMean.Store(math.Float64bits(mean))
	f.gapDev.Store(math.Float64bits(dev))
}

// limit is how long the path may be silent before it is at risk: a few of the peer's intervals, widened by the
// path's own recent jitter, never past fastLimitCap. 0 means the peer is not fast, so there is no fast judgement.
func (f *fastPath) limit(cfg FastBFD) time.Duration {
	iv := time.Duration(f.peerIv.Load())
	if iv <= 0 {
		return 0
	}
	l := time.Duration(cfg.Multiplier) * iv
	mean := math.Float64frombits(f.gapMean.Load())
	dev := math.Float64frombits(f.gapDev.Load())
	if a := time.Duration((mean + 8*dev) * float64(time.Second)); a > l {
		l = a
	}
	if l > fastLimitCap {
		l = fastLimitCap
	}
	return l
}

// fastPublish runs on the protocol loop each tick: it attaches fast state to paths worth supervising and
// publishes the list the monitor works from. It allocates only when the set of paths changes.
func (r *Receiver) fastPublish(now time.Time) {
	f := r.fast
	if f == nil {
		return
	}
	cur := f.paths.Load()
	var list []*fastPath
	var targets []fastTarget
	for _, p := range r.paths {
		if p.parked || !p.ready || now.Sub(p.last) >= r.silenceLimit(p, now) || (p.policy != nil && (p.policy.Blocked || p.policy.Role == Never)) {
			continue
		}
		if p.fast == nil {
			p.fast = &fastPath{local: p.local}
		}
		p.fast.slowHears.Store(p.bfdHears(now))
		list = append(list, p.fast)
		targets = append(targets, fastTarget{fp: p.fast, dg: Datagram{Endpoint: p.endpoint, Local: p.local}})
	}
	same := cur != nil && len(*cur) == len(list)
	if same {
		have := map[*fastPath]bool{}
		for _, fp := range *cur {
			have[fp] = true
		}
		for _, fp := range list {
			if !have[fp] {
				same = false
				break
			}
		}
	}
	if !same {
		f.paths.Store(&list)
		f.sendTo.Store(&targets)
	}
}

// fastReceived records what a BFD frame says about the peer's fast supervision.
func (p *receivePath) fastReceived(payload []byte) {
	if p.fast == nil {
		return
	}
	p.fast.peerIv.Store(int64(payload[3]) * int64(fastUnit))
	p.fast.peerHears.Store(payload[0]&fastHearsBit != 0)
}

// FastStep is one pass of the monitor: send a fast frame on each path whose turn it is and judge each path's
// silence. now must come from the clock given to EnableFastBFD. It is safe to call from a thread other than
// the protocol loop's; RunFast does, and tests call it directly with a fake clock.
func (r *Receiver) FastStep(now time.Time, write DatagramWriter) error {
	f := r.fast
	if f == nil {
		return nil
	}
	targets := f.sendTo.Load()
	if targets == nil {
		return nil
	}
	t := int64(now.Sub(f.origin))
	iv := int64(f.cfg.Interval)
	var first error
	for _, tg := range *targets {
		fp := tg.fp
		limit := fp.limit(f.cfg)
		silent := int64(0)
		if rx := fp.rx.Load(); rx > 0 {
			silent = t - rx
		}
		heard := limit > 0 && rx0(fp) && time.Duration(silent) <= limit
		fp.fastHears.Store(heard)
		bad := limit > 0 && rx0(fp) && (time.Duration(silent) > limit || !fp.peerHears.Load())
		switch {
		case bad:
			if !fp.risk.Load() {
				fp.risk.Store(true)
				fp.downs.Add(1)
			}
			fp.goodSince = 0
		case fp.risk.Load():
			if fp.goodSince == 0 {
				fp.goodSince = t
			}
			hold := 2 * iv
			if hold < int64(5*time.Millisecond) {
				hold = int64(5 * time.Millisecond)
			}
			if t-fp.goodSince >= hold {
				fp.risk.Store(false)
			}
		}
		// Frames go out only once the peer has shown it supervises fast too.
		if fp.peerIv.Load() > 0 && t-fp.lastTx >= iv {
			fp.lastTx = t
			var body [bfdPayload]byte
			if fp.slowHears.Load() {
				body[0] |= 1
			}
			if heard {
				body[0] |= fastHearsBit
			}
			body[1] = bfdMultiplier
			body[2] = byte(bfdInterval / time.Millisecond)
			body[3] = byte(f.cfg.Interval / fastUnit)
			frame, err := r.codec.Encode(BFD, body[:])
			if err != nil {
				if first == nil {
					first = err
				}
				continue
			}
			d := tg.dg
			d.Frame = frame
			if err := write(d); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

func rx0(fp *fastPath) bool { return fp.rx.Load() > 0 }

// nextFast is when the monitor next has something to do, relative to origin, or 0 with nothing published.
func (r *Receiver) fastNextDue(now time.Time) time.Time {
	f := r.fast
	if f == nil {
		return time.Time{}
	}
	targets := f.sendTo.Load()
	if targets == nil || len(*targets) == 0 {
		return time.Time{}
	}
	next := now.Add(time.Hour)
	for _, tg := range *targets {
		due := f.origin.Add(time.Duration(tg.fp.lastTx) + f.cfg.Interval)
		if tg.fp.peerIv.Load() == 0 {
			due = now.Add(2 * time.Millisecond) // waiting to hear the peer's fast interval
		}
		if due.Before(next) {
			next = due
		}
	}
	return next
}

// RunFast is the monitor thread. It locks itself to an OS thread, calls pin once on it (the caller raises the
// thread's priority and pins it to a core there; Core has no platform code), then sleeps until shortly before
// each deadline and spins the rest, so the cadence is not quantised by the OS timer. It returns when ctx ends.
func (r *Receiver) RunFast(ctx context.Context, clock func() time.Time, write DatagramWriter, pin func()) error {
	if r.fast == nil {
		return ErrFrame
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if pin != nil {
		pin()
	}
	const spinFor = 1500 * time.Microsecond
	for ctx.Err() == nil {
		now := clock()
		if err := r.FastStep(now, write); err != nil {
			// A failed write must not stop supervision: the slow tiers report the dead socket.
			_ = err
		}
		due := r.fastNextDue(now)
		if due.IsZero() {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if wait := due.Sub(now); wait > spinFor {
			time.Sleep(wait - spinFor)
		}
		for spins := 0; clock().Before(due); spins++ {
			if spins&0x3ff == 0x3ff && ctx.Err() != nil {
				return nil
			}
		}
	}
	return nil
}
