package bond

import (
	"container/heap"
	"container/list"
	"errors"
	"math"
	"slices"
	"time"
)

type sequenceHeap []uint64

func (h sequenceHeap) Len() int           { return len(h) }
func (h sequenceHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h sequenceHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *sequenceHeap) Push(v any)        { *h = append(*h, v.(uint64)) }
func (h *sequenceHeap) Pop() any          { old := *h; v := old[len(old)-1]; *h = old[:len(old)-1]; return v }

type heldPacket struct {
	payload []byte
	at      time.Time
}

// holeRange is a run of numbers skipped on first arrival: not held, but still asked for
// from the peer's repair cache if neither copy turns up.
type holeRange struct {
	from, to uint64
	at       time.Time
	probe    []byte
}

const (
	maxHoles    = 256
	maxHoleSpan = 4096
	holeLife    = 2 * time.Second
	// holeProbeBytes is how much of the packet after a hole is kept for a Missing predicate: the
	// IP and TCP/UDP headers are enough to classify it, and a full copy per hole is wasted memory.
	holeProbeBytes = 64
)

// addHole records a skipped run of numbers. Striping across lines of different delay skips a
// number every few packets and the other line's copy fills it a moment later, so most holes are
// short-lived. When the table is full, holes that have since filled are dropped first; only if
// every slot still holds a missing number is the oldest evicted. Evicting a live hole would stop
// the exit asking for a packet that really was lost.
func (f *orderedFlow) addHole(h holeRange) {
	if len(f.holes) >= maxHoles {
		f.compactHoles()
	}
	if len(f.holes) >= maxHoles {
		f.holes = f.holes[1:]
	}
	f.holes = append(f.holes, h)
}

// compactHoles drops holes whose numbers have all arrived and trims arrived numbers off the
// ends of the others.
func (f *orderedFlow) compactHoles() {
	kept := f.holes[:0]
	for _, h := range f.holes {
		for h.from < h.to && f.seen.Check(h.from) != ReplayNew {
			h.from++
		}
		for h.to > h.from && f.seen.Check(h.to-1) != ReplayNew {
			h.to--
		}
		if h.from < h.to {
			kept = append(kept, h)
		}
	}
	for i := len(kept); i < len(f.holes); i++ {
		f.holes[i] = holeRange{} // let the dropped probes go
	}
	f.holes = kept
}

// freshStartSlack is how far ahead of sequence 0 the first packet of a new flow may be before the receiver treats
// the flow as returning mid-sequence (see orderedFlow.fresh) instead of waiting for the numbers before it.
const freshStartSlack = 64

type orderedFlow struct {
	holes        []holeRange
	id, expected uint64
	exhausted    bool
	// fresh is true until the first packet of the flow is accepted. A flow this receiver has just created (new,
	// or evicted for capacity or idle and now back) joins the sender's sequence wherever it is: the numbers
	// before the first packet seen were never this flow's to wait for.
	fresh    bool
	open     *list.Element // position on Reorder.open while the flow has a hole or a held packet
	seen     ReplayWindow
	last     time.Time
	deadline time.Time
	pending  map[uint64]heldPacket
	numbers  sequenceHeap
	lru      *list.Element
	// lines is, per line this flow's packets have arrived on, the highest number seen there and when. Each line
	// delivers in send order, so a line that has gone well past a missing number without it will never bring it.
	lines []lineMark
	// goneAt is expected+1 when every active line has passed the number the flow is waiting for: it will not arrive by
	// itself, so a repair is asked for at once and the flow waits out the repair's round trip instead of the timer.
	goneAt uint64
	// laterScanAt throttles Missing's look at the holes behind the first one.
	laterScanAt time.Time
	born        time.Time
}

// lineMark is the highest flow number seen on one line and when it was last heard from.
type lineMark struct {
	key PathKey
	max uint64
	at  time.Time
}

const (
	// laterScanEvery bounds how often Missing sorts a flow's held numbers to look for holes behind the first.
	laterScanEvery = 2 * time.Millisecond
	// evidenceSlack is how many numbers past a missing one a line must have delivered before that line is taken to
	// have lost it. The two copies of a packet leave a few packets apart, so a line can legitimately deliver a few
	// later numbers first.
	evidenceSlack = 8
	// lineActive is how long a line may be silent for a flow and still be expected to carry its packets.
	lineActive = 250 * time.Millisecond
)

// pruneAfter is how long a line may be silent before its entry is dropped. A peer whose source port changes (NAT rebind,
// roaming) adds a key each time, so the tables would otherwise grow for the life of the session.
const pruneAfter = 4 * lineActive

func (f *orderedFlow) noteLine(key PathKey, number uint64, now time.Time) {
	if len(f.lines) >= 8 {
		kept := f.lines[:0]
		for _, l := range f.lines {
			if now.Sub(l.at) < pruneAfter || l.key == key {
				kept = append(kept, l)
			}
		}
		f.lines = kept
	}
	for i := range f.lines {
		if f.lines[i].key == key {
			if number > f.lines[i].max {
				f.lines[i].max = number
			}
			f.lines[i].at = now
			return
		}
	}
	f.lines = append(f.lines, lineMark{key, number, now})
}

// multiLine reports whether packets should be expected on two or more lines: the receiver has that many ready, or that many
// have been heard from recently.
func (r *Reorder) multiLine(now time.Time) bool {
	return r.expectedLines >= 2 || r.lineActiveNow(now) >= 2
}

// lineActiveNow is how many lines have carried any flow recently (see Reorder.lineSeen).
func (r *Reorder) lineActiveNow(now time.Time) int {
	n := 0
	for _, at := range r.lineSeen {
		if now.Sub(at) < lineActive {
			n++
		}
	}
	return n
}

// goneLimit is the verdict "this number can no longer arrive by itself" for every number of the flow at once: numbers below
// the returned limit have been passed by every line that is carrying traffic by at least evidenceSlack. A line that has
// carried other flows but has not delivered for this flow since its current burst began (the flow is new, or came back after
// an idle spell) still owes the number for lineActive, so the opening packets of a burst are covered too: their twins are
// still in flight. ok is false while such a line is owed.
func (r *Reorder) goneLimit(f *orderedFlow, now time.Time) (limit uint64, ok bool) {
	if r.expectedLines > r.lineActiveNow(now) && now.Sub(f.born) < lineActive {
		return 0, false // a ready line has not delivered anything yet: its copies are still in flight
	}
	low := uint64(math.MaxUint64)
	for key, at := range r.lineSeen {
		if now.Sub(at) >= lineActive {
			continue
		}
		mark := -1
		for i := range f.lines {
			if f.lines[i].key == key {
				mark = i
			}
		}
		if mark < 0 || f.lines[mark].at.Before(f.born) || now.Sub(f.lines[mark].at) >= lineActive {
			if now.Sub(f.born) < lineActive {
				return 0, false
			}
			continue
		}
		if f.lines[mark].max < low {
			low = f.lines[mark].max
		}
	}
	if low == math.MaxUint64 {
		return math.MaxUint64, true
	}
	if low < evidenceSlack {
		return 0, true
	}
	return low - evidenceSlack + 1, true
}

// settled reports whether the number the flow is waiting for can no longer arrive: see goneLimit.
func (r *Reorder) settled(f *orderedFlow, now time.Time) bool {
	limit, ok := r.goneLimit(f, now)
	return ok && limit > f.expected
}

type ReorderConfig struct {
	MaxFlows, MaxPackets, MaxBytes int
	Timeout, Idle                  time.Duration
	AllowLate                      bool
	// UDPTimeout, when positive and shorter than Timeout, is how long a hole in a UDP flow
	// holds back later packets. UDP cannot be repaired, so waiting the full TCP budget only
	// stalls the flow; a straggler is still delivered late (AllowLate).
	UDPTimeout time.Duration
	// FirstArrivalUDP delivers a UDP packet the moment its first copy arrives, as PRP and HSR
	// do, instead of holding it behind a hole. The skipped numbers are still accepted if they
	// show up later (AllowLate).
	FirstArrivalUDP bool
	// FirstArrivalTCP does the same for TCP. A hole in a bonded flow is almost always the
	// slower path's copy still in flight, so holding the flow behind it only adds that path's
	// delay (and its jitter) to every segment; TCP tolerates the brief reordering, and the
	// skipped segment is still delivered when it lands.
	FirstArrivalTCP bool
}

// defaultMaxFlows is how many flows a receiver keeps ordering state for. The table was 1024 and live it was always
// full: every flow that fell out and came back was recreated from nothing (see orderedFlow.fresh). A flow's state is
// a few hundred bytes plus 1 KiB of duplicate window once it carries traffic; only flows with a hole or a held packet
// cost any time (see Reorder.open), so a large table is cheap to keep.
const defaultMaxFlows = 32768

// snapshotIdleFlows is how many of the most recently used flows without a hole or held packet a recovery snapshot
// carries. Every flow with something outstanding is always included. A flow left out comes back as a new flow, which
// the fresh-flow rule makes harmless, so the snapshot stays small however large the table is.
const snapshotIdleFlows = 2048

func DefaultReorderConfig() ReorderConfig {
	return ReorderConfig{defaultMaxFlows, 2048, 4 * 1024 * 1024, 30 * time.Millisecond, 120 * time.Second, true, 0, true, true}
}

type ReorderStats struct {
	Delivered, Duplicates, Late, Gaps, Skipped, DeadlineFlushes, CapacityFlushes uint64
	// Protocol split (IPv4 protocol of the packet after the hole) for diagnosing loss.
	// The protocol is that of the packet after the hole (Skipped) or of the late packet itself (Late); Other is anything that
	// is neither TCP nor UDP (ICMP, ARP, non-IP frames), which the TCP and UDP counts leave out.
	SkippedTCP, SkippedUDP, SkippedOther, LateTCP, LateUDP, LateOther uint64
	// Lost is Skipped minus the skipped packets that arrived afterwards: packets that
	// never came. Computed in Stats.
	Lost, LostTCP, LostUDP, LostOther uint64
	// How long a hole waits before it is declared lost, as currently adapted to the
	// paths' RTT difference (milliseconds).
	TimeoutMS, UDPTimeoutMS                                       float64
	EvictedFlows, ExpiredFlows, DroppedPackets, DroppedBytes      uint64
	BufferedPackets, BufferedBytes, Flows, PeakPackets, PeakBytes int
}

// Reorder owns independent flow sequences. The server actor serializes calls.
// Only buffered payloads are copied; delivered payloads retain caller ownership.
type Reorder struct {
	config ReorderConfig
	flows  map[uint64]*orderedFlow
	lru    list.List
	// open holds the flows that have a hole or a held packet, in the order they became so. Everything that runs
	// on the receive loop (deadlines, repair requests, capacity pressure) walks this list, never the whole table.
	open    list.List
	nextDue time.Time
	stats   ReorderStats
	// rebased counts flows that returned mid-sequence and were started at their first packet instead of being
	// charged a phantom hole. Kept out of ReorderStats on purpose: that struct is part of the peer-to-peer
	// recovery snapshot, and this is a local diagnostic.
	rebased uint64
	// evidence holds a TCP packet that arrives ahead of a hole while the flow runs on two or more lines, and releases
	// it as soon as the lines show the missing packet is gone, instead of delivering on first arrival.
	evidence        bool
	evidenceFlushes uint64
	// lineSeen is when each line last carried a packet of any flow. A new flow inherits it, so its opening packets are
	// held for the other line's copy too instead of only once that line has delivered for the flow.
	lineSeen map[PathKey]time.Time
	// expectedLines is how many lines the receiver has ready. Before the slower line's first packet arrives lineSeen knows
	// only the fast line; without this the start of a session would be taken for a single-line flow.
	expectedLines int
}

// SetEvidenceHold turns the evidence-based TCP hold on or off. It only applies to packets pushed with PushVia.
func (r *Reorder) SetEvidenceHold(on bool) { r.evidence = on }

// SetExpectedLines tells the reorder buffer how many lines are ready, including ones that have not yet delivered anything.
func (r *Reorder) SetExpectedLines(n int) { r.expectedLines = n }

// EvidenceFlushes is how many holes were found lost on every active line (and asked for from the repair cache at once).
func (r *Reorder) EvidenceFlushes() uint64 { return r.evidenceFlushes }

// RebasedFlows is how many returning flows were started at their first packet (see orderedFlow.fresh).
func (r *Reorder) RebasedFlows() uint64 { return r.rebased }

// markOpen puts f on the open list. Call it wherever a flow gains a hole or a held packet.
func (r *Reorder) markOpen(f *orderedFlow) {
	if f.open == nil {
		f.open = r.open.PushBack(f)
	}
}

// idle reports whether f has nothing outstanding.
func (f *orderedFlow) idle() bool { return len(f.numbers) == 0 && len(f.holes) == 0 }

// closeIfIdle takes f off the open list once nothing is outstanding on it.
func (r *Reorder) closeIfIdle(f *orderedFlow) {
	if f.open != nil && f.idle() {
		r.open.Remove(f.open)
		f.open = nil
	}
}

func NewReorder(config ReorderConfig) (*Reorder, error) {
	if config.MaxFlows < 1 || config.MaxPackets < 1 || config.MaxBytes < 1 || config.Timeout < 0 || config.Idle <= 0 {
		return nil, errors.New("invalid reorder bounds")
	}
	return &Reorder{config: config, flows: make(map[uint64]*orderedFlow)}, nil
}
func (r *Reorder) Stats() ReorderStats {
	result := r.stats
	result.Flows = len(r.flows)
	result.TimeoutMS = r.config.Timeout.Seconds() * 1000
	result.UDPTimeoutMS = r.config.UDPTimeout.Seconds() * 1000
	sub := func(a, b uint64) uint64 {
		if b >= a {
			return 0
		}
		return a - b
	}
	result.LostTCP, result.LostUDP = sub(result.SkippedTCP, result.LateTCP), sub(result.SkippedUDP, result.LateUDP)
	result.LostOther = sub(result.SkippedOther, result.LateOther)
	result.Lost = sub(result.Skipped, result.Late)
	return result
}
func (r *Reorder) remove(f *orderedFlow, expired bool) {
	for _, p := range f.pending {
		r.stats.BufferedBytes -= len(p.payload)
		r.stats.DroppedBytes += uint64(len(p.payload))
	}
	r.stats.BufferedPackets -= len(f.pending)
	r.stats.DroppedPackets += uint64(len(f.pending))
	if expired {
		r.stats.ExpiredFlows++
	} else {
		r.stats.EvictedFlows++
	}
	delete(r.flows, f.id)
	r.lru.Remove(f.lru)
	if f.open != nil {
		r.open.Remove(f.open)
		f.open = nil
	}
}
func (r *Reorder) expire(now time.Time) {
	for r.lru.Len() > 0 {
		f := r.lru.Front().Value.(*orderedFlow)
		if now.Sub(f.last) < r.config.Idle {
			break
		}
		r.remove(f, true)
	}
}
func (r *Reorder) deadline(f *orderedFlow) {
	f.deadline = time.Time{}
	for _, p := range f.pending {
		timeout := r.config.Timeout
		if u := r.config.UDPTimeout; u > 0 && u < timeout && ipProto(p.payload) == 17 {
			timeout = u
		}
		due := p.at.Add(timeout)
		if f.deadline.IsZero() || due.Before(f.deadline) {
			f.deadline = due
		}
	}
	if !f.deadline.IsZero() && (r.nextDue.IsZero() || f.deadline.Before(r.nextDue)) {
		r.nextDue = f.deadline
	}
}
func (r *Reorder) advance(f *orderedFlow, number uint64) {
	if number == math.MaxUint64 {
		f.exhausted = true
	} else {
		f.expected = number + 1
	}
}
func (r *Reorder) drain(f *orderedFlow, out *[][]byte) {
	for !f.exhausted && len(f.numbers) > 0 && f.numbers[0] == f.expected {
		number := heap.Pop(&f.numbers).(uint64)
		p := f.pending[number]
		delete(f.pending, number)
		r.stats.BufferedPackets--
		r.stats.BufferedBytes -= len(p.payload)
		r.stats.Delivered++
		*out = append(*out, p.payload)
		r.advance(f, number)
	}
	r.deadline(f)
}
func ipProto(p []byte) byte {
	if len(p) >= 20 && p[0]>>4 == 4 {
		return p[9]
	}
	return 0
}
func (r *Reorder) gap(f *orderedFlow, number uint64, after []byte) {
	if number <= f.expected {
		return
	}
	r.stats.Gaps++
	gap := number - f.expected
	switch ipProto(after) {
	case 6:
		r.stats.SkippedTCP += gap
	case 17:
		r.stats.SkippedUDP += gap
	default:
		r.stats.SkippedOther += gap
	}
	if math.MaxUint64-r.stats.Skipped < gap {
		r.stats.Skipped = math.MaxUint64
	} else {
		r.stats.Skipped += gap
	}
}
func (r *Reorder) flush(f *orderedFlow, out *[][]byte, capacity bool) {
	r.gap(f, f.numbers[0], f.pending[f.numbers[0]].payload)
	f.expected = f.numbers[0]
	if capacity {
		r.stats.CapacityFlushes++
	} else {
		r.stats.DeadlineFlushes++
	}
	r.drain(f, out)
}
func (r *Reorder) due(now time.Time, out *[][]byte) {
	if r.nextDue.IsZero() || now.Before(r.nextDue) {
		return
	}
	r.nextDue = time.Time{}
	// Only open flows can have a deadline (a deadline needs a held packet), so the walk is as long as the
	// outstanding work, not the table.
	for e := r.open.Front(); e != nil; {
		f := e.Value.(*orderedFlow)
		next := e.Next()
		for !f.deadline.IsZero() && !now.Before(f.deadline) {
			r.flush(f, out, false)
		}
		if !f.deadline.IsZero() && (r.nextDue.IsZero() || f.deadline.Before(r.nextDue)) {
			r.nextDue = f.deadline
		}
		e = next
	}
}
func (r *Reorder) Push(id, number uint64, payload []byte, now time.Time) [][]byte {
	return r.push(id, number, payload, now, false)
}

// PushVia is Push for a packet that arrived on the line key. The line is remembered so a hole can be released the
// moment the line its twin would come on has moved past it.
func (r *Reorder) PushVia(id, number uint64, payload []byte, now time.Time, key PathKey) [][]byte {
	if !r.evidence {
		return r.push(id, number, payload, now, false)
	}
	if r.lineSeen == nil {
		r.lineSeen = make(map[PathKey]time.Time, 4)
	}
	if len(r.lineSeen) >= 8 {
		for k, at := range r.lineSeen {
			if now.Sub(at) >= pruneAfter && k != key {
				delete(r.lineSeen, k)
			}
		}
	}
	r.lineSeen[key] = now
	f := r.flows[id]
	if f != nil && now.Sub(f.last) >= lineActive {
		f.born = now // back after an idle spell: a new burst, whose twins are still in flight
	}
	if f == nil {
		out := r.push(id, number, payload, now, true)
		if f = r.flows[id]; f != nil {
			f.noteLine(key, number, now)
		}
		return out
	}
	f.noteLine(key, number, now)
	out := r.push(id, number, payload, now, true)
	if f = r.flows[id]; f != nil {
		if len(f.numbers) > 0 && f.numbers[0] != f.expected && r.settled(f, now) && f.goneAt != f.expected+1 {
			f.goneAt = f.expected + 1
			r.evidenceFlushes++
		}
	}
	return out
}

func (r *Reorder) push(id, number uint64, payload []byte, now time.Time, viaLine bool) [][]byte {
	r.expire(now)
	f := r.flows[id]
	if f == nil {
		if len(r.flows) >= r.config.MaxFlows {
			r.remove(r.lru.Front().Value.(*orderedFlow), false)
		}
		f = &orderedFlow{id: id, pending: make(map[uint64]heldPacket), seen: ReplayWindow{width: flowReplayWidth}, fresh: true, born: now}
		f.lru = r.lru.PushBack(f)
		r.flows[id] = f
	}
	f.last = now
	r.lru.MoveToBack(f.lru)
	var out [][]byte
	if !f.seen.Accept(number) {
		r.stats.Duplicates++
		r.due(now, &out)
		return out
	}
	if f.fresh {
		// Without this a flow that comes back at sequence N invents a hole of N packets: the packet (and, for
		// anything that is not IPv4 TCP/UDP, every one behind it) waits out the reorder timeout, and N is
		// counted as skipped and lost though nothing was ever missing.
		f.fresh = false
		// A few packets of reordering at the start of a genuinely new flow are still waited for (the other
		// path's copy of packet 0 is usually just behind); only a start far beyond that is a flow returning.
		if number > f.expected+freshStartSlack && !f.exhausted {
			f.expected = number
			r.rebased++
		}
	}
	if f.exhausted || number < f.expected {
		if r.config.AllowLate {
			out = append(out, payload)
			r.stats.Delivered++
			r.stats.Late++
			noteLateDist(f.expected - number)
			switch ipProto(payload) {
			case 6:
				r.stats.LateTCP++
			case 17:
				r.stats.LateUDP++
			default:
				r.stats.LateOther++
			}
		} else {
			r.stats.Duplicates++
		}
	} else if number == f.expected {
		out = append(out, payload)
		r.stats.Delivered++
		r.advance(f, number)
		r.drain(f, &out)
	} else if r.config.Timeout == 0 || len(payload) > r.config.MaxBytes || (r.config.FirstArrivalUDP && ipProto(payload) == 17) || (r.config.FirstArrivalTCP && ipProto(payload) == 6 && !(viaLine && r.evidence && r.multiLine(now))) {
		for len(f.numbers) > 0 && f.numbers[0] < number {
			r.flush(f, &out, true)
		}
		if number > f.expected && number-f.expected <= maxHoleSpan {
			f.addHole(holeRange{f.expected, number, now, append([]byte(nil), payload[:min(len(payload), holeProbeBytes)]...)})
			r.markOpen(f)
		}
		r.gap(f, number, payload)
		r.advance(f, number)
		out = append(out, payload)
		r.stats.Delivered++
		r.drain(f, &out)
	} else {
		for r.stats.BufferedPackets >= r.config.MaxPackets || r.stats.BufferedBytes+len(payload) > r.config.MaxBytes {
			var oldest *orderedFlow
			for e := r.open.Front(); e != nil; e = e.Next() {
				candidate := e.Value.(*orderedFlow)
				if !candidate.deadline.IsZero() && (oldest == nil || candidate.deadline.Before(oldest.deadline)) {
					oldest = candidate
				}
			}
			if oldest == f && number < f.numbers[0] {
				r.gap(f, number, payload)
				r.advance(f, number)
				out = append(out, payload)
				r.stats.Delivered++
				r.stats.CapacityFlushes++
				r.drain(f, &out)
				r.due(now, &out)
				return out
			}
			r.flush(oldest, &out, true)
		}
		if number == f.expected {
			out = append(out, payload)
			r.stats.Delivered++
			r.advance(f, number)
			r.drain(f, &out)
		} else {
			f.pending[number] = heldPacket{append([]byte(nil), payload...), now}
			heap.Push(&f.numbers, number)
			r.markOpen(f)
			r.stats.BufferedPackets++
			r.stats.BufferedBytes += len(payload)
			if r.stats.BufferedPackets > r.stats.PeakPackets {
				r.stats.PeakPackets = r.stats.BufferedPackets
			}
			if r.stats.BufferedBytes > r.stats.PeakBytes {
				r.stats.PeakBytes = r.stats.BufferedBytes
			}
			r.deadline(f)
		}
	}
	r.due(now, &out)
	return out
}
func (r *Reorder) Poll(now time.Time) [][]byte {
	r.expire(now)
	var out [][]byte
	r.due(now, &out)
	return out
}

type MissingPacket struct{ Flow, Number uint64 }

func (r *Reorder) Missing(now time.Time, delay time.Duration, limit int, predicate func([]byte) bool) []MissingPacket {
	var out []MissingPacket
	if limit <= 0 {
		return out
	}
	// Walk the open flows only: a flow with no hole and no held packet has nothing to ask for. Idle ones leave
	// the list as they are met (holes expire after holeLife, held packets are released or dropped).
	for e := r.open.Front(); e != nil && len(out) < limit; {
		f := e.Value.(*orderedFlow)
		next := e.Next()
		e = next
		kept := f.holes[:0]
		for _, h := range f.holes {
			if now.Sub(h.at) > holeLife {
				continue
			}
			kept = append(kept, h)
			if now.Before(h.at.Add(delay)) || (predicate != nil && !predicate(h.probe)) {
				continue
			}
			for n := h.from; n < h.to && len(out) < limit; n++ {
				if f.seen.Check(n) == ReplayNew {
					out = append(out, MissingPacket{f.id, n})
				}
			}
		}
		f.holes = kept
		if f.idle() {
			r.closeIfIdle(f)
			continue
		}
		if r.evidence && len(f.numbers) >= 2 && now.Sub(f.laterScanAt) >= laterScanEvery && (predicate == nil || predicate(f.pending[f.numbers[0]].payload)) {
			// Holes behind the first one are judged on their own. Otherwise a second double-lost number that opens while
			// the first is being repaired is only asked for once the first is back, and its own repair then arrives after
			// the hold deadline.
			f.laterScanAt = now
			if gl, ok := r.goneLimit(f, now); ok && gl > f.numbers[0] {
				sorted := append([]uint64(nil), f.numbers...)
				slices.Sort(sorted)
				for a := 0; a+1 < len(sorted) && len(out) < limit; a++ {
					for n := sorted[a] + 1; n < sorted[a+1] && n < gl && len(out) < limit; n++ {
						if f.seen.Check(n) == ReplayNew {
							out = append(out, MissingPacket{f.id, n})
						}
					}
				}
			}
		}
		gone := f.goneAt != 0 && f.goneAt == f.expected+1
		if len(f.numbers) == 0 || (!gone && now.Before(f.deadline.Add(delay-r.config.Timeout))) || (predicate != nil && !predicate(f.pending[f.numbers[0]].payload)) {
			continue
		}
		for n := f.expected; n < f.numbers[0] && len(out) < limit; n++ {
			out = append(out, MissingPacket{f.id, n})
		}
	}
	return out
}
