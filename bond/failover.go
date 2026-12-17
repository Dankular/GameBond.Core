package bond

import (
	"encoding/binary"
	"math"
	"time"
)

// Failover replay mirrors Python's failover_replay. A ready path that has been
// silent for longer than suspectAfter is "suspect": bulk traffic avoids it while
// another path is alive, and the packets it carried since just before it went
// quiet are replayed on the best live path. Replays reuse the original flow and
// sequence number, so the receiver keeps whichever copy arrives first.

const (
	failoverCacheLimit = repairCacheMax // packets queued per suspect transition (the whole cache)
	failoverPerTick    = 1024           // replays sent per Maintenance call: effectively one burst
	// A path silent this long is "at risk": not yet declared suspect, but every bulk
	// packet is also copied onto a healthy path so nothing sent into a dying link is
	// lost while detection catches up.
	riskFloor         = 150 * time.Millisecond
	ackStallFloor     = 60 * time.Millisecond // least silence that marks a busy path stalled
	failoverPathLimit = 1.5                   // seconds; half of the 3s eligibility timeout
)

type replayItem struct{ key MissingPacket }

// EnableFailover turns on suspect-path tracking and replay. Off by default.
func (s *Sender) EnableFailover(on bool) { s.failover = on }

func (s *Sender) suspectAfter(p *receivePath) time.Duration {
	probe := s.r.probeInterval.Seconds()
	after := math.Max(2.5*probe, 4*p.rtt+8*p.jitter)
	return time.Duration(math.Min(failoverPathLimit, after) * float64(time.Second))
}

// atRisk reports a ready path that has gone quiet for longer than a healthy one
// ever does (BFD and probes arrive every 100 ms) but is not yet suspect.
func (s *Sender) atRisk(p *receivePath, now time.Time) bool {
	if !p.ready || p.last.IsZero() {
		return false
	}
	if p.fast != nil && p.fast.risk.Load() {
		return true // fast supervision (fastbfd.go): quiet for a few of its intervals
	}
	after := math.Max(riskFloor.Seconds(), 1.5*s.r.probeInterval.Seconds()+4*p.jitter)
	if now.Sub(p.last) >= time.Duration(after*float64(time.Second)) {
		return true
	}
	// Passive: traffic is going out but no acknowledgement has come back for a few
	// round trips, long before the probe clock would notice.
	return p.hasFeedback && p.budget.AckStalled(s.r.seconds(now), ackStallLimit(p))
}

// ackStallLimit is how long a busy path may go without an acknowledgement.
func ackStallLimit(p *receivePath) float64 {
	rtt := p.budget.rawSRTT
	if rtt <= 0 {
		rtt = p.rtt
	}
	return math.Max(ackStallFloor.Seconds(), 3*rtt+4*p.budget.rttVar)
}

func (s *Sender) pathSuspect(p *receivePath, now time.Time) bool {
	return p.ready && (p.bfdDown() || now.Sub(p.last) >= s.suspectAfter(p))
}

// failoverStep updates suspect state, queues replays on a new suspicion, and
// sends a bounded number of queued replays on the best live path.
func (s *Sender) failoverStep(now time.Time, writer DatagramWriter) error {
	var live []*receivePath
	for _, p := range s.eligible(now, true) {
		if !s.pathSuspect(p, now) {
			live = append(live, p)
		}
	}
	for _, p := range s.r.paths {
		if !p.ready {
			p.suspect = false
			continue
		}
		suspect := s.pathSuspect(p, now)
		switch {
		case suspect && !p.suspect:
			p.suspect = true
			s.stats.FailoverSuspected++
			s.queueReplays(p, now)
			// Its frames will never be reported by the peer: count them lost now, so a
			// packet whose other copy was lost too is resent instead of waiting for them.
			for _, key := range p.budget.LostPending() {
				s.stats.DeadPathLost++
				s.sackLoss(key, now)
			}
		case !suspect && p.suspect:
			p.suspect = false
			s.stats.FailoverRecovered++
		}
	}
	timestamp := s.r.seconds(now)
	for sent := 0; sent < failoverPerTick; {
		queue := &s.replayQueue
		if len(*queue) == 0 {
			queue = &s.replayBulk
		}
		if len(*queue) == 0 {
			break
		}
		item := (*queue)[0]
		cached := s.repairs[item.key]
		if cached == nil || (queue == &s.replayQueue && now.Sub(cached.at) > replayMaxAge) {
			// Gone, or a game packet too old to matter. TCP segments are always replayed.
			*queue = (*queue)[1:]
			s.stats.FailoverReplayDropped++
			continue
		}
		size := len(cached.payload) + Overhead + 24
		var target *receivePath
		bestScore := math.Inf(1)
		for _, p := range s.fitPaths(live, size) {
			ready, err := p.budget.ReadyAt(size, timestamp)
			if err != nil {
				return err
			}
			if math.Max(ready, p.pacer.ReadyAt(size+28, timestamp)) > timestamp+.000001 || !s.recoveryAllow(p, size+28, now) {
				continue
			}
			probe := 0.
			if p.hasRTT {
				probe = p.rtt
			}
			if score := ready + p.budget.TransitSeconds(size, probe); score < bestScore {
				bestScore, target = score, p
			}
		}
		if target == nil {
			if len(live) == 0 {
				// Nothing to replay on: drop rather than hold stale packets.
				s.stats.FailoverReplayDropped += uint64(len(s.replayQueue) + len(s.replayBulk))
				s.replayQueue, s.replayBulk = nil, nil
			}
			break
		}
		body := make([]byte, 24+len(cached.payload))
		binary.BigEndian.PutUint64(body, item.key.Flow)
		binary.BigEndian.PutUint64(body[8:], item.key.Number)
		binary.BigEndian.PutUint64(body[16:], target.txEpoch)
		copy(body[24:], cached.payload)
		frame, err := s.r.codec.Encode(Striped, body)
		if err != nil {
			return err
		}
		if !s.written(Datagram{Endpoint: target.endpoint, Frame: frame, Local: target.local, TrafficClass: outerTrafficClassForPath(cached.payload, target)}, target, now, writer) {
			break
		}
		sequence := binary.BigEndian.Uint64(frame[37:])
		target.budget.Sent(sequence, len(frame), timestamp)
		target.budget.Tag(sequence, item.key)
		cached.sent++
		cached.origin = target
		cached.carry(target)
		*queue = (*queue)[1:]
		s.recoverySpent(target, size+28, now)
		s.stats.FailoverReplayed++
		s.stats.Copies++
		sent++
	}
	return nil
}

// healthySibling reports whether a path other than p, still ready and not
// suspect, already carried a copy of the packet. Replaying it would only add a
// duplicate: if that copy is lost too, the selective acknowledgement resends it.
func (s *Sender) healthySibling(e *repairEntry, p *receivePath, now time.Time) bool {
	for _, q := range e.carried {
		if q != p && q.ready && !q.suspect && !s.pathSuspect(q, now) {
			return true
		}
	}
	return false
}

// queueReplays queues the cached packets p carried since just before it went
// quiet, oldest first, at most failoverCacheLimit.
func (s *Sender) queueReplays(p *receivePath, now time.Time) {
	since := p.last.Add(-time.Duration(p.rtt * float64(time.Second)))
	var picked []MissingPacket
	for e := s.repairOrder.Back(); e != nil && len(picked) < failoverCacheLimit; e = e.Prev() {
		entry := e.Value.(*repairEntry)
		if entry.origin == p && !entry.at.Before(since) {
			if s.healthySibling(entry, p, now) {
				s.stats.ReplaySkipped++
				continue
			}
			picked = append(picked, entry.key)
		}
	}
	for i := len(picked) - 1; i >= 0; i-- {
		if entry := s.repairs[picked[i]]; entry != nil && !repairable(entry.payload) {
			s.replayQueue = append(s.replayQueue, replayItem{picked[i]})
		} else {
			s.replayBulk = append(s.replayBulk, replayItem{picked[i]})
		}
	}
}
