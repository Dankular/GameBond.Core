package bond

import (
	"math"
	"time"
)

// Fast lane. Duplicating every packet makes a bulk flow no faster than the slower of two lines, because each
// line carries the whole stream. A heavy bulk flow (above laneMbps for a window) instead sends each data packet
// once, down the single best line, and the other line carries only its reserve: parity rows plus the repair
// cache and the usual loss recovery. First-packet-wins is untouched on the receive side: whatever arrives
// twice (a repair copy, a late retransmission) is discarded as a duplicate exactly as before.
//
// The lane is an option that is off by default and it gives way to full duplication whenever it is not clearly
// safe: fewer than two live lines, a rough or queueing lane, an aggregate-reduction episode, lab or
// loss-tiered modes. Small and priority traffic is never routed through it.

const (
	// laneHold is how long a chosen lane stays chosen unless it turns rough, so the flow does not flip
	// between lines on small differences in arrival time.
	laneHold = 3 * time.Second
	// laneQueueMax is the standing queue (smoothed RTT over the minimum) at which a lane counts as full.
	// Past it the flow goes back to duplicating, so the lane can never sit on a bufferbloated line.
	laneQueueMax = .040
	// laneAvoid is how long a line that filled up as the lane is passed over for another.
	laneAvoid = 30 * time.Second
)

// laneExtraRows is how many parity rows a lane flow gets on top of the adaptive count (parityRows).
var laneExtraRows = 0

// SetFastLane sets the sustained bulk rate (Mbit/s) above which a flow rides the fast lane; 0 turns it off.
func (s *Sender) SetFastLane(aboveMbps float64) {
	s.laneMbps = aboveMbps
	if aboveMbps <= 0 {
		s.lane = nil
	}
}

// laneSafe is the path set for which the lane may be used at all.
func (s *Sender) laneSafe(now time.Time) bool {
	return s.laneMbps > 0 && !s.labMode && !s.lossTiered && !s.aggregateReductionActive(now)
}

// laneFull has hysteresis: the line the flow already rides may queue up to laneQueueMax, but a line must be
// below half of it to be taken as the lane, so the flow does not flap between lane and duplication.
func (s *Sender) laneFull(p *receivePath) bool {
	limit := laneQueueMax
	if p != s.lane {
		limit /= 2
	}
	return p.budget.hasMin && p.budget.rawSRTT-p.budget.minRTT > limit
}

// fastLanePath picks the line a heavy flow rides alone, among the lines bulk may use now, or nil when the flow
// must keep full duplication. The choice is the line that delivers soonest, held for laneHold.
func (s *Sender) fastLanePath(paths []*receivePath, ready, transit map[*receivePath]float64, now time.Time) *receivePath {
	if !s.laneSafe(now) {
		return nil
	}
	live := s.copyPaths(now, true)
	if len(live) < 2 {
		s.lane = nil
		return nil
	}
	ts := s.r.seconds(now)
	usable := func(p *receivePath) bool {
		return !s.pathRough(p, now, ts) && !s.laneFull(p) && !p.bfdDown()
	}
	// A reserve is needed: at least two lines must be alive, so parity has somewhere else to go. The reserve line
	// may be queued or rough (duplication itself fills a slow line's queue before the lane starts); only the lane
	// has to be calm.
	reserve := 0
	for _, p := range live {
		if !p.bfdDown() && !s.pathSuspect(p, now) {
			reserve++
		}
	}
	if reserve < 2 {
		s.lane = nil
		return nil
	}
	// A lane that has filled up is not the fast line. Remember it, so the next lane is tried on the other line and
	// the flow settles on whichever line holds the flow without queueing.
	if s.lane != nil && s.laneFull(s.lane) {
		if s.laneFullAt == nil {
			s.laneFullAt = make(map[*receivePath]time.Time)
		}
		s.laneFullAt[s.lane] = now
		s.stats.LaneFull++
	}
	var best *receivePath
	score := math.Inf(1)
	held := false
	for _, p := range paths {
		if !usable(p) {
			continue
		}
		if p == s.lane && now.Sub(s.laneSince) < laneHold {
			best, held = p, true
			break
		}
		v := ready[p] + transit[p]
		if at, ok := s.laneFullAt[p]; ok && now.Sub(at) < laneAvoid {
			v += 1 // seconds: any untried line goes first
		}
		if v < score {
			best, score = p, v
		}
	}
	if best == nil {
		s.lane = nil
		return nil
	}
	if !held && best != s.lane {
		s.lane, s.laneSince = best, now
		s.stats.LaneSwitches++
	}
	return best
}
