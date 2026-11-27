package bond

import (
	"math"
	"time"
)

// burstModel measures how a sender's losses cluster. The recovery layers (parity rows, the
// repair cache, the ask schedule, the stripe calm hold) used to size themselves from an average
// loss rate or a count of lost frames, which cannot tell one lost frame in eight from eight in a
// row. This watches runs of consecutive lost numbers within a flow and keeps their length and
// spacing, so each layer can ask the same question: how long are the bursts I must survive right now?
//
// It only observes. Nothing here sends, drops or delays a frame.
type burstModel struct {
	open      map[uint64]*burstRun // the run still growing, per flow id
	runEW     float64              // smoothed length of closed runs (frames)
	maxLen    float64              // longest recent run, decayed with burstMaxHalfLife
	maxAt     time.Time
	gapEW     float64 // smoothed seconds between the starts of runs
	lastStart time.Time
	lastAt    time.Time // last lost frame seen
	runs      uint64
	longest   uint64
}

type burstRun struct {
	first, last uint64
	n           int
	at          time.Time
}

const (
	// burstJoin is how many numbers apart two losses may be and still be one run. Striping
	// alternates lines, so a burst on both lines is every number, a burst on one is every second.
	burstJoin = 3
	// burstClose is how long a run stays open for another loss to join it.
	burstClose = 120 * time.Millisecond
	// burstActive is how long after the last loss the model still counts as seeing bursts.
	burstActive      = 10 * time.Second
	burstMaxHalfLife = 10 * time.Second
)

// burstAdaptive lets the recovery layers size themselves from the burst model. Tests turn it off
// to compare against the fixed policy.
var burstAdaptive = true

// note records one lost frame of a flow (called once per loss the sender learns of).
func (m *burstModel) note(key MissingPacket, now time.Time) {
	if m.open == nil {
		m.open = make(map[uint64]*burstRun)
	}
	m.settle(now)
	m.lastAt = now
	r := m.open[key.Flow]
	if r != nil {
		if key.Number >= r.first && key.Number <= r.last {
			return // a loss already counted (a tail probe reports what SACK did)
		}
		if key.Number > r.last && key.Number-r.last <= burstJoin {
			r.n++
			r.last, r.at = key.Number, now
			return
		}
		if key.Number < r.first && r.first-key.Number <= burstJoin {
			r.n++
			r.first, r.at = key.Number, now
			return
		}
		m.close(key.Flow, r)
	}
	if !m.lastStart.IsZero() {
		gap := now.Sub(m.lastStart).Seconds()
		if m.gapEW == 0 {
			m.gapEW = gap
		} else {
			m.gapEW = .8*m.gapEW + .2*gap
		}
	}
	m.lastStart = now
	m.open[key.Flow] = &burstRun{first: key.Number, last: key.Number, n: 1, at: now}
}

// settle closes runs nothing has joined for burstClose.
func (m *burstModel) settle(now time.Time) {
	for id, r := range m.open {
		if now.Sub(r.at) >= burstClose {
			m.close(id, r)
		}
	}
}

func (m *burstModel) close(id uint64, r *burstRun) {
	delete(m.open, id)
	n := float64(r.n)
	if m.runs == 0 {
		m.runEW = n
	} else {
		m.runEW = .8*m.runEW + .2*n
	}
	m.runs++
	if uint64(r.n) > m.longest {
		m.longest = uint64(r.n)
	}
	if n >= m.decayedMax(r.at) {
		m.maxLen, m.maxAt = n, r.at
	}
}

func (m *burstModel) decayedMax(now time.Time) float64 {
	if m.maxAt.IsZero() {
		return 0
	}
	return m.maxLen * math.Exp2(-now.Sub(m.maxAt).Seconds()/burstMaxHalfLife.Seconds())
}

// active reports whether losses were seen within burstActive.
func (m *burstModel) active(now time.Time) bool {
	return !m.lastAt.IsZero() && now.Sub(m.lastAt) < burstActive
}

// length is the burst length the recovery layers should plan for: the larger of the smoothed run
// and half the recent worst one, so one long burst keeps the cover up for a while without a
// string of short ones inflating it. Zero when no loss was seen recently.
func (m *burstModel) length(now time.Time) float64 {
	if !burstAdaptive {
		return 0
	}
	if !m.active(now) {
		return 0
	}
	m.settle(now)
	cur := 0.
	for _, r := range m.open {
		cur = math.Max(cur, float64(r.n))
	}
	return math.Max(cur, math.Max(m.runEW, .5*m.decayedMax(now)))
}
