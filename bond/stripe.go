package bond

import (
	"math"
	"time"
)

// Heavy-flow striping. Duplicating every packet makes the bonded link no faster than its
// slower path, which is right for a game or a call but caps a video download at one link's
// speed. A flow that keeps sending above the threshold is striped across the paths instead
// (each packet once, the fair split picks the path); lost packets are still asked for from
// the repair cache, and the flow goes back to duplication when it slows down.

const stripeWindow = 500 * time.Millisecond

// SetStripeAbove sets the sustained rate (Mbit/s) above which a bulk flow is striped
// rather than duplicated; 0 keeps every flow duplicated.
func (s *Sender) SetStripeAbove(mbps float64) { s.stripeMbps = mbps }

func (s *Sender) noteFlowRate(f *sendFlow, bytes int, now time.Time) {
	if s.stripeMbps <= 0 && s.laneMbps <= 0 {
		f.striped, f.stripeOn, f.laneHeavy = false, false, false
		return
	}
	if f.rateAt.IsZero() || now.Sub(f.rateAt) > 4*stripeWindow {
		f.rateAt, f.rateBytes = now, 0
	}
	f.rateBytes += bytes + Overhead
	if dt := now.Sub(f.rateAt); dt >= stripeWindow {
		mbps := float64(f.rateBytes) * 8 / dt.Seconds() / 1e6
		switch {
		case s.stripeMbps <= 0:
			f.striped = false
		case mbps >= s.stripeMbps:
			f.striped = true
		case mbps < s.stripeMbps/2:
			f.striped = false
		}
		switch {
		case s.laneMbps <= 0:
			f.laneHeavy = false
		case mbps >= s.laneMbps:
			f.laneHeavy = true
		case mbps < s.laneMbps/2:
			f.laneHeavy = false
		}
		f.rateAt, f.rateBytes = now, 0
	}
	f.stripeOn = f.striped && s.stripeCalm(now)
}

// StripedFlows counts the flows currently striped.
func (s *Sender) StripedFlows() int {
	n := 0
	for _, f := range s.flows {
		if f.stripeOn {
			n++
		}
	}
	return n
}

// Striping gives up first-arrival redundancy, so a path only joins the stripe set while it
// is calm, and it leaves at once when it shows a spike. Each path has its own hold, so one
// flapping line cannot toggle the others; striping is on while at least two paths are in
// the set. A rough path keeps getting duplicated priority traffic and repair copies, it
// just carries no striped bulk. With fewer than two calm paths bulk duplicates as before.
const (
	stripeHold       = 10 * time.Second
	stripeCalmLoss   = .015
	stripeCalmJitter = .020
	stripeRecheck    = 2 * time.Millisecond
	// A path that joins (or rejoins) the stripe set while another path is established
	// ramps its share from stripeRampFloor to full over stripeRamp.
	stripeRamp      = 5 * time.Second
	stripeRampFloor = .1
)

// stripeState is the per-path calm hold and ramp bookkeeping.
type stripeState struct {
	since, lastSeen, calmUntil time.Time
	next                       float64 // seconds: earliest the path may carry more striped bytes while ramping
	// roughSince is when the current rough episode began (zero when calm); episodes are the starts of recent
	// ones, so a line that keeps flapping is held for the full time while a single short outage is not.
	roughSince time.Time
	lastDown   time.Time // last time the line's liveness check reported it down
	episodes   []time.Time
	ramp       time.Duration // how long the rejoin ramp lasts for this episode
}

func (s *Sender) stripeStateFor(p *receivePath, now time.Time) *stripeState {
	if s.grp.stripe == nil {
		s.grp.stripe = make(map[*receivePath]*stripeState)
	}
	st := s.grp.stripe[p]
	if st == nil || now.Sub(st.lastSeen) > 2*time.Second {
		// A path unseen for a while (or new) starts afresh; keep a running hold.
		hold := time.Time{}
		if st != nil {
			hold = st.calmUntil
		}
		st = &stripeState{calmUntil: hold}
		s.grp.stripe[p] = st
	}
	return st
}

// pathRough is the original all-paths calm test, evaluated for one path.
// outageLossGrace is how long after a line's liveness check last said "down" its loss figures are not held against it:
// they measure the outage itself, which the down state already accounted for, not the line's steady-state loss.
// Delay, jitter and liveness still count, and repair copies keep riding the line throughout.
const outageLossGrace = 5 * time.Second

func (s *Sender) pathRoughAfterOutage(p *receivePath, now time.Time, ts float64) bool {
	return s.atRisk(p, now) || s.pathSuspect(p, now) || s.hinted(p.local, now) || p.jitter > stripeCalmJitter || p.bfdDown() ||
		(p.budget.hasMin && p.budget.rawSRTT-p.budget.minRTT > math.Max(.060, 3*p.budget.minRTT))
}

func (s *Sender) pathRough(p *receivePath, now time.Time, ts float64) bool {
	if st := s.grp.stripe[p]; st != nil {
		if p.bfdDown() {
			st.lastDown = now
		} else if !st.lastDown.IsZero() && now.Sub(st.lastDown) < outageLossGrace {
			return s.pathRoughAfterOutage(p, now, ts)
		}
	}
	return s.atRisk(p, now) || s.pathSuspect(p, now) || s.hinted(p.local, now) || p.steerOn ||
		s.lossEstimate(p, ts) >= stripeCalmLoss || p.jitter > stripeCalmJitter || p.bfdDown() ||
		(p.budget.hasMin && p.budget.rawSRTT-p.budget.minRTT > math.Max(.060, 3*p.budget.minRTT))
}

// stripeSet is the calm paths bulk may use (cached for stripeRecheck). Only the lines
// bulk is allowed on are judged, so a line outside the bulk group cannot veto striping.
func (s *Sender) stripeSet(now time.Time) []*receivePath {
	if !s.grp.setAt.IsZero() && now.Sub(s.grp.setAt) < stripeRecheck {
		return s.grp.set
	}
	s.grp.setAt = now
	ts := s.r.seconds(now)
	var set []*receivePath
	for _, p := range s.eligibleFor(ClassBulk, now, true) {
		st := s.stripeStateFor(p, now)
		st.lastSeen = now
		if s.pathRough(p, now, ts) {
			st.calmUntil = now.Add(s.stripeHoldFor(st, now))
			st.since = time.Time{}
		} else if st.roughSince.IsZero() == false && now.After(st.calmUntil) {
			st.roughSince = time.Time{}
		}
		if now.Before(st.calmUntil) {
			continue
		}
		if st.since.IsZero() {
			st.since = now
		}
		set = append(set, p)
	}
	if len(s.grp.stripe) > len(s.r.paths) {
		for p, st := range s.grp.stripe {
			if now.Sub(st.lastSeen) > 2*time.Second {
				delete(s.grp.stripe, p)
			}
		}
	}
	s.grp.set = set
	s.stats.StripePaths = uint64(len(set))
	return set
}

// stripeHoldAt is how long a line that just looked rough stays out of the stripe set. Isolated
// short bursts clear fast (the parity and repair layers already adapted); a long burst, or one
// that keeps coming, keeps the full hold so a flapping line cannot rejoin between bursts.
func (s *Sender) stripeHoldAt(now time.Time) time.Duration {
	if !burstAdaptive {
		return stripeHold
	}
	b := s.burst.length(now)
	if b >= 4 || (b > 0 && s.burst.gapEW > 0 && s.burst.gapEW < 2) {
		return stripeHold
	}
	return stripeHold / 2
}

// Rejoin timing scales with the outage. A line that was rough for a second or two is back in the set about as
// long after it recovers (never less than stripeMinHold); a long outage is held up to the full stripeHoldAt, and a
// line that has had stripeFlapEpisodes episodes within stripeFlapWindow is always held the full time. The rejoin
// ramp scales the same way. Duplicated priority traffic and repair copies still ride the line throughout: only
// bulk striping waits, and first-packet-wins and recovery are untouched.
const (
	stripeMinHold      = 1500 * time.Millisecond
	stripeFlapEpisodes = 3
	stripeFlapWindow   = 60 * time.Second
	stripeMinRamp      = time.Second
)

func (s *Sender) stripeHoldFor(st *stripeState, now time.Time) time.Duration {
	full := s.stripeHoldAt(now)
	if st.roughSince.IsZero() {
		st.roughSince = now
		kept := st.episodes[:0]
		for _, e := range st.episodes {
			if now.Sub(e) < stripeFlapWindow {
				kept = append(kept, e)
			}
		}
		st.episodes = append(kept, now)
	}
	span := now.Sub(st.roughSince)
	hold := min(max(span, stripeMinHold), full)
	if len(st.episodes) >= stripeFlapEpisodes {
		hold = full
	}
	st.ramp = min(max(2*span, stripeMinRamp), stripeRamp)
	if len(st.episodes) >= stripeFlapEpisodes {
		st.ramp = stripeRamp
	}
	return hold
}

func (s *Sender) stripeCalm(now time.Time) bool { return len(s.stripeSet(now)) >= 2 }

func inSet(set []*receivePath, p *receivePath) bool {
	for _, q := range set {
		if q == p {
			return true
		}
	}
	return false
}

// stripeWeight is 1 except for a path that recently joined the set while another path in
// the set is already established: it ramps from stripeRampFloor to 1 over stripeRamp.
func (s *Sender) stripeWeight(p *receivePath, now time.Time) float64 {
	st := s.grp.stripe[p]
	if st == nil || st.since.IsZero() {
		return 1
	}
	ramp := st.ramp
	if ramp <= 0 {
		ramp = stripeRamp
	}
	age := now.Sub(st.since)
	if age >= ramp {
		return 1
	}
	for _, q := range s.grp.set {
		if q == p {
			continue
		}
		if o := s.grp.stripe[q]; o != nil && !o.since.IsZero() && now.Sub(o.since) >= ramp {
			return stripeRampFloor + (1-stripeRampFloor)*age.Seconds()/ramp.Seconds()
		}
	}
	return 1
}

// stripeCapacity is the path's measured rate (bytes/s), capped by its policy rate when set.
func (s *Sender) stripeCapacity(p *receivePath) float64 {
	rate := p.budget.rate
	if p.policy != nil {
		mbps := p.policy.DownloadMbps
		if s.r.role == "client" {
			mbps = p.policy.UploadMbps
		}
		if mbps > 0 {
			rate = math.Min(rate, mbps*125000)
		}
	}
	return rate
}

// bulkRate is the rate the fair split charges a sent packet against: the budget rate for a
// duplicated flow, the policy-capped, ramp-weighted capacity for a striped one. A ramping
// path is also paced to its weighted share.
func (s *Sender) bulkRate(f *sendFlow, p *receivePath, now time.Time, ts float64, wire int) float64 {
	if !f.stripeOn {
		return p.budget.rate
	}
	w := s.stripeWeight(p, now)
	rate := math.Max(1, s.stripeCapacity(p)*w)
	if w < 1 {
		if st := s.grp.stripe[p]; st != nil {
			st.next = math.Max(st.next, ts) + float64(wire)/rate
		}
	}
	return rate
}

// stripeAvailable restricts a striped packet to stripe-set paths that are not holding back
// for their ramp. It returns the usable paths; (nil, wait) when the set is busy; or the
// unchanged list with the flow switched to duplication when no set path is in play.
func (s *Sender) stripeAvailable(f *sendFlow, available, paths []*receivePath, ready map[*receivePath]float64, now time.Time, ts float64) ([]*receivePath, time.Duration) {
	set := s.grp.set
	var out []*receivePath
	for _, p := range available {
		if !inSet(set, p) {
			continue
		}
		if st := s.grp.stripe[p]; st != nil && st.next > ts+.000001 && s.stripeWeight(p, now) < 1 {
			continue
		}
		out = append(out, p)
	}
	if len(out) > 0 {
		return out, 0
	}
	earliest := math.Inf(1)
	for _, p := range paths {
		if inSet(set, p) {
			at := ready[p]
			if st := s.grp.stripe[p]; st != nil {
				at = math.Max(at, st.next)
			}
			earliest = math.Min(earliest, at)
		}
	}
	if math.IsInf(earliest, 1) {
		f.stripeOn = false
		return available, 0
	}
	return nil, time.Duration(math.Max(.0005, earliest-ts) * float64(time.Second))
}
