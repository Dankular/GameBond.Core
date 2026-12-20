package bond

import (
	"container/list"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"sort"
	"time"
)

type DatagramWriter func(Datagram) error
type sendFlow struct {
	key        string
	id, number uint64
	exhausted  bool
	last       time.Time
	lru        *list.Element
	// parity accumulator for the current group (fec_send.go)
	fecBase uint64
	fecMask uint8
	fecXor  []byte
	fecPath *receivePath // path the group's newest packet used
	fecRS   [fecMaxRows][]byte
	// flow pinning (pin.go)
	pin, backup *receivePath
	// heavy-flow striping (stripe.go)
	rateAt    time.Time
	rateBytes int
	striped   bool // rate says heavy
	stripeOn  bool // heavy and every path calm: actually striped
	// fast lane (fastlane.go)
	laneHeavy bool // rate says heavy enough for the fast lane
	laneOn    bool // this packet went down the lane alone, with parity as its reserve
}

// Loss steering: measured loss at or above lossSteerRatio, measured within lossSteerLife
// seconds, moves bulk off a path while another path is cleaner.
const (
	lossSteerRatio = 0.04 // smoothed loss that moves bulk off a path
	lossSteerExit  = 0.02 // smoothed loss below which it may return
	lossSteerHold  = 3.0  // seconds a path stays out once steered away
)

type SenderStats struct {
	// Fast lane (fastlane.go): packets sent down the lane alone, and how often the lane moved to another line.
	LanePackets, LaneSwitches, LaneFull uint64
	// RFC 8084-inspired aggregate congestion backstop. It reduces redundant wire
	// traffic after persistent congestion; it does not replace per-path control.
	CongestionBreakerTrips                                                                   uint64
	CongestionBreakerState                                                                   string
	AggregateSentBytesPerSecond, AggregateDeliveredBytesPerSecond, AggregateExpiredByteRatio float64
	AggregateWindowLossRatio                                                                 float64
	AggregateWindowSentBytes                                                                 uint64
	// Datagrams refused because they exceed the session's datagram limit. Nothing else says so: the caller
	// gets ErrFrame, so these counters are the only trace of a limit that is smaller than the traffic.
	RefusedOversize, RefusedOversizeLargest, DatagramLimit                                                                                                                                                                                                                                                                                                                                                                                                                                          uint64
	PayloadPackets, PayloadBytes, Copies, StripedPackets, PriorityCopies, TCPControlPackets, WireLimited, SocketErrors, RepairCopies, RepairRequests, RepairUnavailableSent, RepairExhausted, RepairNANotCached, RepairNAAged, RepairNAAttempts, RepairThrottled, MTUNoFit, FailoverSuspected, FailoverRecovered, FailoverReplayed, FailoverReplayDropped, LossSteered, BulkDuplicates, BulkDupSkipped, ParitySent, FlowsPinned, FastReroutes, PinSpills, HeavyStriped, BackboneCopies, StripePaths uint64
	// Why Bulk declined to send the packet at the head of the queue (each decline holds every flow behind it until the
	// returned wake time). WaitUS sums the wake delays the sender asked for, so WaitUS/count is the mean hold.
	BulkHoldNoEligible, BulkHoldMTU, BulkHoldByWindow, BulkHoldByRate, BulkHoldByWire, BulkHoldRateUS, BulkHoldNoPathReady, BulkHoldNoPathReadyUS, BulkHoldStripe, BulkHoldLane, BulkHoldPin, BulkHoldPinUS, BulkHoldCopyGate, BulkHoldWrite uint64
	// Selective-acknowledgement loss handling: frames seen lost on a path, answered by an
	// immediate resend, held back because a sibling copy may still arrive, or not
	// recoverable (no cached payload: UDP, or too old).
	SackLost, SackResent, SackHeld, SackUnrecoverable uint64
	// Repairs we asked for, by what the arrival showed (the DSACK idea, RFC 2883, applied to our own asks):
	// an asked packet that lands sooner than a round trip after the ask was never lost, only late, so the ask
	// was spurious; one that lands later may have been answered. RepairAskScale is how far the wait before
	// asking has been widened because asks kept turning out spurious.
	RepairSpurious, RepairAnswered uint64
	RepairAskScale                 float64
	// Why a lost frame could not be resent: never cached (UDP or oversize), gone from
	// the cache by age or size, or every resend attempt used. ReplaySkipped counts
	// failover replays not sent because a healthy path already held a copy.
	SackNotRepairable, SackExpired, SackExhausted, ReplaySkipped uint64
	// RepairAttemptsRefunded counts repairs sent while every line was BFD-down: sent, but not charged against the packet's attempts.
	RepairAttemptsRefunded uint64
	// RecoveryPeak10ms is the most recovery frames (resends and replays) sent in any
	// 10 ms window: how bursty recovery has been.
	RecoveryPeak10ms uint64
	// RecoveryEscapes counts times a repair had been held the full limit and was let through.
	RecoveryEscapes uint64
	// DeadPathLost counts frames on a path that stopped answering, declared lost at once.
	DeadPathLost             uint64
	TailProbed, ParityRSSent uint64
	ParityOnData             uint64 // parity frames also sent on the line that carried the data (ParityBothLines)
}

// Sender is the actor-owned transmit half. A caller retries a pending bulk
// packet at the returned time, servicing Receive/Tick/urgent queues meanwhile.
type Sender struct {
	// Scratch space reused by Bulk on every packet (the sender runs on one goroutine).
	availScratch      []*receivePath
	bodyScratch       []byte
	r                 *Receiver
	flows             map[string]*sendFlow
	parityOpen        map[*sendFlow]struct{} // flows holding a partly filled parity group
	parityMin         int                    // parity rows per group: floor and ceiling (0 = built-in)
	parityMax         int
	parityBoth        bool // send each parity frame on the data line as well as on the other line
	heat              float64 // decaying count of recently lost frames
	heatAt            time.Time
	strictDuplication bool
	// compact sends payload frames in the 30-byte wire form (codec_compact.go); receivers always accept both.
	compact           bool
	burst             burstModel      // how losses cluster (burstmodel.go)
	deferred          []deferredFrame // staggered parity rows waiting for their time
	lru               list.List
	bulkClock         float64
	peer              [16]byte
	hasPeer           bool
	stats             SenderStats
	waitStart         time.Time
	waiters           []*Budget
	repairs           map[MissingPacket]*repairEntry
	repairOrder       list.List
	repairRequests    map[MissingPacket]*list.Element
	requestOrder      list.List
	asked             map[MissingPacket]*askedRepair
	askedOrder        list.List
	nextRepairRequest time.Time
	repairTokens      float64
	repairTokensAt    time.Time
	failover          bool
	repairFastDup     bool
	pinning           bool
	// backlog is how many bulk packets the transmit queue holds; the queue sets it before each Bulk call. A deep
	// backlog means waiting for a busy pinned line costs more than the reordering a spill risks.
	backlog int
	stripeMbps        float64
	calmUntil         time.Time
	calmChecked       time.Time
	calm              bool
	grp               groupConfig // named line groups, backbone copies, per-path stripe state (groups.go, stripe.go)
	lossTiered        bool        // tests only: loss-driven parity/duplication instead of always duplicating
	laneMbps          float64     // fast lane threshold (fastlane.go); 0 = off
	lane              *receivePath
	laneSince         time.Time
	laneFullAt        map[*receivePath]time.Time
	labMode           bool // preserve modeled path loss and delay instead of adaptively masking them
	stripeBeforeLab   float64
	failoverBeforeLab bool
	lossTracking      bool
	replayQueue       []replayItem // game traffic first
	replayBulk        []replayItem // TCP segments: TCP resends these itself
	recWinStart       time.Time
	lastGame          time.Time // last latency-sensitive (non-TCP) packet sent
	recHeldSince      time.Time
	recEscapeUntil    time.Time
	recWinCount       uint64
	tombs             map[MissingPacket]*tombstone
	tombOrder         []tombstoneRef
	hints             map[int]pathHint
	askScale          float64 // >= 1: widens the wait before asking for a hole while asks keep proving spurious
	spuriousRate      float64
	aggregateBreaker  aggregateCongestionBreaker
}

func NewSender(r *Receiver, initial, maximum float64) (*Sender, error) {
	if r == nil || len(r.paths) != 0 {
		return nil, errors.New("configure native sender before accepting paths")
	}
	if _, err := NewBudget(initial, maximum); err != nil {
		return nil, err
	}
	r.initialRate = initial
	r.maxRate = maximum
	r.probeInterval = 250 * time.Millisecond
	snd := &Sender{r: r, flows: make(map[string]*sendFlow), repairs: make(map[MissingPacket]*repairEntry), repairRequests: make(map[MissingPacket]*list.Element), asked: make(map[MissingPacket]*askedRepair)}
	r.arrived = snd.noteArrival
	return snd, nil
}

// EnableLossTracking makes replicated priority sends use DATA_COPY so the peer
// can score each path's copy (Python's loss_tracking option).
func (s *Sender) EnableLossTracking(on bool) { s.lossTracking = on }

// SetLabMode disables adaptive loss protection and loss-aware path steering so
// a topology lab can observe the impairment applied by its virtual links.
func (s *Sender) SetLabMode(on bool) {
	if on == s.labMode {
		return
	}
	if on {
		s.stripeBeforeLab, s.failoverBeforeLab = s.stripeMbps, s.failover
		s.stripeMbps, s.failover = 0, false
	} else {
		s.stripeMbps, s.failover = s.stripeBeforeLab, s.failoverBeforeLab
	}
	s.labMode = on
}

// EnableDelayControl lets each path's budget cut its rate when a standing
// queue builds without loss (config delay_control). Existing paths follow.
func (s *Sender) EnableDelayControl(on bool) {
	s.r.delayControl = on
	for _, p := range s.r.paths {
		p.budget.delayControl = on
	}
}

// SetDelayAssertive makes delay control act on smaller standing queues and on
// TCP-limited bulk (config delay_assertive).
func (s *Sender) SetDelayAssertive(on bool) {
	s.r.delayAssertive = on
	for _, p := range s.r.paths {
		p.budget.delayAssertive = on
	}
}

type pathHint struct {
	until  time.Time
	reason string
}

// SetPathHint marks an uplink (by its local slot) as degraded by an outside
// signal such as the Starlink dish's own statistics. Bulk steers away from a
// hinted path while any other is usable and adaptive redundancy switches on;
// gameplay copies keep using every path. The hint lapses at until.
func (s *Sender) SetPathHint(local int, degraded bool, until time.Time, reason string) {
	if !degraded {
		delete(s.hints, local)
		return
	}
	if s.hints == nil {
		s.hints = make(map[int]pathHint)
	}
	s.hints[local] = pathHint{until: until, reason: reason}
}

func (s *Sender) hinted(local int, now time.Time) bool {
	h, ok := s.hints[local]
	return ok && now.Before(h.until)
}

// HintedPaths reports the uplink slots currently hinted degraded.
func (s *Sender) HintedPaths(now time.Time) []int {
	var out []int
	for local := range s.hints {
		if s.hinted(local, now) {
			out = append(out, local)
		}
	}
	sort.Ints(out)
	return out
}

func (s *Sender) Stats() SenderStats { return s.stats }
func (s *Sender) syncPeer() {
	if s.r.handshake.hasPeer && (!s.hasPeer || s.peer != s.r.handshake.peer) {
		clear(s.flows)
		clear(s.parityOpen)
		s.deferred = nil
		s.lru.Init()
		s.bulkClock = 0
		s.peer = s.r.handshake.peer
		s.hasPeer = true
		s.waiters = nil
		s.waitStart = time.Time{}
		clear(s.repairs)
		s.repairOrder.Init()
		clear(s.repairRequests)
		s.requestOrder.Init()
		clear(s.asked)
		s.askedOrder.Init()
		s.nextRepairRequest = time.Time{}
		s.replayQueue = nil
		s.replayBulk = nil
	}
}
func (s *Sender) eligible(now time.Time, boost bool) []*receivePath {
	// A path BFD has declared down gets no data: copies sent into a dead line are wasted
	// and its pending frames only raise false loss. If that would leave nothing to send on,
	// the down paths are used anyway (sending and hoping beats silence).
	if paths := s.eligibleWith(now, boost, true); len(paths) > 0 {
		return paths
	}
	return s.eligibleWith(now, boost, false)
}

// copyPaths is every path a redundancy copy may use. BFD "down" and its hold-down only
// keep first copies off a flapping line: a duplicate sent into a line that is really
// dead costs bandwidth and nothing else, while withholding it when BFD is wrong (heavy
// load on a jittery link starves its frames) leaves the one remaining line as the only
// copy, so any loss there is permanent. A path silent for 3 s is still left out.
func (s *Sender) copyPaths(now time.Time, boost bool) []*receivePath {
	if mask := s.classMask(ClassBulk); mask != 0 {
		if paths := s.groupPaths(mask, now, false); len(paths) > 0 {
			return paths
		}
	}
	if paths := s.eligibleWith(now, boost, false); len(paths) > 0 {
		return paths
	}
	return s.eligibleWith(now, boost, true)
}

func (s *Sender) eligibleWith(now time.Time, boost, skipDown bool) []*receivePath {
	var all, primary, secondary, backup []*receivePath
	for _, p := range s.r.paths {
		if !p.ready || now.Sub(p.last) >= 3*time.Second || (skipDown && p.bfdDown()) {
			continue
		}
		if !s.r.policyEnabled {
			all = append(all, p)
			continue
		}
		if p.policy == nil || (s.r.role == "client" && !p.policyConfirmed) || p.policy.Blocked || p.policy.Role == Never {
			continue
		}
		switch p.policy.Role {
		case Primary:
			primary = append(primary, p)
		case Secondary:
			secondary = append(secondary, p)
		case Backup:
			backup = append(backup, p)
		}
	}
	if !s.r.policyEnabled {
		return all
	}
	if len(primary) > 0 {
		if boost {
			return append(primary, secondary...)
		}
		return primary
	}
	if len(secondary) > 0 {
		return secondary
	}
	return backup
}

// fitPaths keeps only paths whose discovered outbound MTU can carry a datagram
// of size bytes. When none fit, RFC 8899 forbids sending the oversized data
// packet; the caller holds or rejects it while probing continues.
func (s *Sender) fitPaths(paths []*receivePath, size int) []*receivePath {
	if !s.r.mtuDiscovery {
		return paths
	}
	fit := make([]*receivePath, 0, len(paths))
	for _, p := range paths {
		if p.mtu == nil || p.mtu.PathMTU() >= size {
			fit = append(fit, p)
		} else {
			p.mtuSkips++
		}
	}
	if len(fit) == 0 {
		s.stats.MTUNoFit++
		return nil
	}
	return fit
}
func (s *Sender) written(d Datagram, p *receivePath, now time.Time, writer DatagramWriter) bool {
	return s.writeFrame(d, p, now, writer, 0)
}

// Priority frames: a small game copy may run a capped line's wire pacer this many bytes past its
// burst credit. The cap is strict, and bulk fills a capped line right up to it, so without this
// every game copy that arrives while bulk is flowing is refused at that line (a fifth or more of
// them in the three-line simulation), which is the one packet first-packet-wins needs on every
// line. The frame is still charged in full, so bulk waits for it, and the overshoot is a constant
// few hundred bytes, never a rate. Frames above priorityBorrowMaxFrame get no borrow.
const (
	priorityBorrowBytes    = 1200
	priorityBorrowMaxFrame = 512
)

// borrowSeconds is how much later than now a frame of size bytes may still be released.
func (s *Sender) borrowSeconds(p *receivePath, size, borrow int) float64 {
	if borrow <= 0 || size > priorityBorrowMaxFrame || p.pacer.rate <= 0 {
		return 0
	}
	return float64(borrow) / p.pacer.rate
}

func (s *Sender) writeFrame(d Datagram, p *receivePath, now time.Time, writer DatagramWriter, borrow int) bool {
	timestamp := s.r.seconds(now)
	if p != nil && p.policy != nil && s.r.role == "client" && isPayloadKind(d.Frame) && (!p.policyConfirmed || p.policy.Blocked || p.policy.Role == Never) {
		return false
	}
	if p != nil && p.policy != nil && p.pacer.ReadyAt(len(d.Frame)+28, timestamp) > timestamp+.000001+s.borrowSeconds(p, len(d.Frame)+28, borrow) {
		s.stats.WireLimited++
		s.cancelProbe(d)
		return false
	}
	wire := d
	if s.compact && isPayloadKind(d.Frame) {
		wire.Frame = Compact(d.Frame)
	}
	err := writer(wire)
	s.r.Sent(wire, err)
	if err != nil {
		s.stats.SocketErrors++
		s.cancelProbe(d)
		return false
	}
	if p != nil {
		if p.policy != nil {
			p.pacer.Sent(len(wire.Frame)+28, timestamp)
		}
		kind := d.Frame[36]
		if kind != Data && kind != Striped && kind != StripedShort {
			p.budget.UnpacedSent(len(d.Frame), timestamp, true)
		}
		if kind == Probe {
			var token [24]byte
			packet, err := s.r.codec.tx.Open(nil, nonceFor(d.Frame), d.Frame[HeaderSize:], d.Frame[:HeaderSize])
			if err == nil {
				copy(token[:], packet)
				if pending, ok := s.r.probes[token]; ok {
					pending.at = now
					s.r.probes[token] = pending
					p.probeSent++
				}
			}
		}
	}
	return true
}
func nonceFor(frame []byte) []byte {
	nonce := make([]byte, 12)
	copy(nonce[4:], frame[37:45])
	return nonce
}
func (s *Sender) cancelProbe(d Datagram) {
	if len(d.Frame) < Overhead || d.Frame[36] != Probe {
		return
	}
	payload, err := s.r.codec.tx.Open(nil, nonceFor(d.Frame), d.Frame[HeaderSize:], d.Frame[:HeaderSize])
	if err == nil && len(payload) == 24 {
		var token [24]byte
		copy(token[:], payload)
		delete(s.r.probes, token)
	}
}

// Controls observes strict configured wire ceilings, including feedback/probes.
// A denied control write is retried by protocol timers, as in the Python Node.
func (s *Sender) Controls(result ReceiveResult, now time.Time, writer DatagramWriter) {
	s.syncPeer()
	if !s.labMode {
		for _, key := range result.Lost {
			s.sackLoss(key, now)
		}
	}
	if !s.labMode {
		for i, key := range result.Repairs {
			cached := s.repairs[key]
			if cached == nil || now.Sub(cached.at) >= s.repairLife() || cached.attempts >= repairAttempts {
				switch {
				case cached == nil:
					s.stats.RepairNANotCached++
				case now.Sub(cached.at) >= s.repairLife():
					s.stats.RepairNAAged++
				default:
					s.stats.RepairNAAttempts++
				}
				// Tell the requester to stop waiting: one answer per request (a
				// key already queued for repair is not answered).
				if s.repairRequests[key] == nil && i < len(result.RepairPaths) {
					body := make([]byte, 16)
					binary.BigEndian.PutUint64(body, key.Flow)
					binary.BigEndian.PutUint64(body[8:], key.Number)
					at := result.RepairPaths[i]
					before := len(result.Send)
					if s.r.write(RepairNA, body, at.Local, at.Remote, &result) == nil && len(result.Send) > before {
						s.stats.RepairUnavailableSent++
					}
				}
				continue
			}
			if cached := s.repairs[key]; cached != nil {
				s.queueRepair(key, cached.payload)
			} else if s.repairRequests[key] == nil {
				s.repairRequests[key] = s.requestOrder.PushBack(key)
			}
			if len(s.repairRequests) > 4096 {
				oldest := s.requestOrder.Front()
				delete(s.repairRequests, oldest.Value.(MissingPacket))
				s.requestOrder.Remove(oldest)
			}
		}
		for _, key := range result.Unavailable {
			// The peer will never repair this packet: stop asking.
			if asked := s.asked[key]; asked != nil {
				asked.at, asked.attempts, asked.exhausted = now, 99, true
			}
		}
	}
	for _, d := range result.Send {
		s.written(d, s.r.paths[PathKey{d.Local, d.Endpoint}], now, writer)
	}
}

// refuseOversize records a datagram the session's limit refused.
func (s *Sender) refuseOversize(size int) {
	s.stats.RefusedOversize++
	s.stats.RefusedOversizeLargest = max(s.stats.RefusedOversizeLargest, uint64(size))
	s.stats.DatagramLimit = uint64(s.r.mtu)
}

func (s *Sender) Urgent(payload []byte, replicate bool, now time.Time, writer DatagramWriter) (int, error) {
	s.syncPeer()
	if len(payload)+Overhead > s.r.mtu {
		s.refuseOversize(len(payload) + Overhead)
		return 0, ErrFrame
	}
	// Priority traffic is copied onto every ready path from its first packet, like bulk.
	if s.labMode {
		replicate = false
	} else {
		replicate = replicate || !s.lossTiered
		if s.aggregateReductionActive(now) {
			replicate = false
		}
	}
	paths := s.fitPaths(s.eligibleFor(ClassGameplay, now, true), len(payload)+Overhead)
	if len(paths) == 0 {
		return 0, ErrPathMTU
	}
	sort.Slice(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		ca, cb := math.Inf(1), math.Inf(1)
		if !s.labMode {
			if a.hasRTT {
				ca = a.rtt/2 + 2*a.jitter
			}
			if b.hasRTT {
				cb = b.rtt/2 + 2*b.jitter
			}
		}
		if ca == cb {
			return a.endpoint.Compare(b.endpoint) < 0
		}
		return ca < cb
	})
	kind := Data
	// A DataCopy tells the peer to expect a copy on every path it would use itself (its own role
	// logic, which knows nothing of our groups). When groups leave a line out, that line would be
	// scored as having lost copies it was never sent, so the frame goes as plain Data then.
	if replicate && s.lossTracking && s.copiesMatchPeerExpectation(paths, now) {
		kind = DataCopy
	}
	frame, err := s.r.codec.Encode(kind, payload)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, p := range paths {
		if s.writeFrame(Datagram{Endpoint: p.endpoint, Frame: frame, Local: p.local, TrafficClass: outerTrafficClassForPath(payload, p)}, p, now, writer, priorityBorrowBytes) {
			p.budget.UnpacedSent(len(frame), s.r.seconds(now), false)
			sent++
			s.stats.PriorityCopies++
			if !replicate {
				break
			}
		}
	}
	if sent > 0 {
		if IsTCPControl(payload) {
			s.stats.TCPControlPackets++
		} else {
			s.noteGame(now)
		}
		s.stats.PayloadPackets++
		s.stats.PayloadBytes += uint64(len(payload))
		s.stats.Copies += uint64(sent)
	}
	return sent, nil
}

// copiesMatchPeerExpectation reports whether paths covers every line the peer's copy ledger will
// expect a priority copy on. Without groups it always does.
func (s *Sender) copiesMatchPeerExpectation(paths []*receivePath, now time.Time) bool {
	if !s.groupsActive() {
		return true
	}
	for _, want := range s.eligible(now, true) {
		covered := false
		for _, p := range paths {
			if p == want {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func (s *Sender) flow(key string, now time.Time) (*sendFlow, error) {
	for s.lru.Len() > 0 {
		f := s.lru.Front().Value.(*sendFlow)
		if now.Sub(f.last) < 120*time.Second {
			break
		}
		delete(s.flows, f.key)
		s.lru.Remove(f.lru)
	}
	if f := s.flows[key]; f != nil && !f.exhausted {
		return f, nil
	}
	if f := s.flows[key]; f != nil {
		delete(s.flows, key)
		s.lru.Remove(f.lru)
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	return &sendFlow{key: key, id: binary.BigEndian.Uint64(id[:]), last: now}, nil
}

// ResumeBulk counts only real time spent with a bulk packet waiting. Call it
// after a timer/event wakeup while that packet remains queued, never for idle.
func (s *Sender) ResumeBulk(now time.Time) {
	if !s.waitStart.IsZero() {
		for _, b := range s.waiters {
			b.RecordWait(s.r.seconds(s.waitStart), s.r.seconds(now))
		}
	}
	s.waiters = nil
	s.waitStart = time.Time{}
}
func (s *Sender) Bulk(payload []byte, key string, now time.Time, writer DatagramWriter) (bool, time.Time, error) {
	s.syncPeer()
	if len(payload)+Overhead+24 > s.r.mtu {
		s.refuseOversize(len(payload) + Overhead + 24)
	}
	if len(key) > 512 || len(payload)+Overhead+24 > s.r.mtu {
		return false, now, ErrFrame
	}
	if IsTCPControl(payload) {
		n, err := s.Urgent(payload, false, now, writer)
		return n > 0, now.Add(time.Millisecond), err
	}
	paths := s.eligibleFor(ClassBulk, now, true)
	if len(paths) == 0 {
		s.stats.BulkHoldNoEligible++
		return false, now.Add(5 * time.Millisecond), nil
	}
	timestamp := s.r.seconds(now)
	size := len(payload) + Overhead + 24
	if s.failover {
		// A silent path is probably down: bulk avoids it while any other path is
		// alive; probes and gameplay copies still use it.
		var alive []*receivePath
		for _, p := range paths {
			if !s.pathSuspect(p, now) {
				alive = append(alive, p)
			}
		}
		if len(alive) > 0 {
			paths = alive
		}
	}
	if len(s.hints) > 0 {
		var clear []*receivePath
		for _, p := range paths {
			if !s.hinted(p.local, now) {
				clear = append(clear, p)
			}
		}
		if len(clear) > 0 {
			paths = clear
		}
	}
	// Loss-aware striping: a path whose smoothed delivery loss is high stops carrying
	// new bulk while a cleaner path exists. Both ends do this from their own acks, so
	// downstream bulk leaves a lossy Starlink link even though the dish hint only
	// reaches the client. Entry and exit use different thresholds and a minimum hold,
	// so a noisy reading cannot flap bulk on and off the link.
	if len(paths) > 1 && !s.labMode {
		var clean []*receivePath
		for _, p := range paths {
			if !s.lossSteered(p, s.r.seconds(now)) {
				clean = append(clean, p)
			}
		}
		if len(clean) > 0 && len(clean) < len(paths) {
			paths = clean
		}
	}
	paths = s.fitPaths(paths, size)
	if len(paths) == 0 {
		s.stats.BulkHoldMTU++
		return false, now.Add(time.Second), nil
	}
	// Protection needs wire room on a capped line: a parity row or a copy that the strict pacer
	// refuses is a packet left unprotected exactly when the line is full. Bulk therefore leaves one
	// parity row's worth (1/fecK) of each frame free, so the protection that follows always fits.
	reserve := 0
	if len(paths) > 1 && !s.labMode && !s.lossTiered && !s.aggregateReductionActive(now) {
		reserve = (size + 28) / fecK
	}
	ready := make(map[*receivePath]float64, len(paths))
	transit := make(map[*receivePath]float64, len(paths))
	primaryReady := false
	primaryDelayed := false
	for _, p := range paths {
		at, err := p.budget.ReadyAt(size, timestamp)
		if err != nil {
			return false, now, err
		}
		ready[p] = math.Max(at, p.pacer.ReadyAt(size+28+reserve, timestamp))
		if p.policy != nil && p.policy.Role == Primary {
			if ready[p] <= timestamp+.000001 {
				primaryReady = true
			}
			if p.budget.hasMin && p.budget.srtt-p.budget.minRTT > .025 {
				primaryDelayed = true
			}
		}
	}
	if s.r.policyEnabled && primaryReady && !primaryDelayed {
		selected := paths[:0]
		for _, p := range paths {
			if p.policy != nil && p.policy.Role == Primary {
				selected = append(selected, p)
			}
		}
		paths = selected
	}
	best := math.Inf(1)
	for _, p := range paths {
		probe := 0.
		if p.hasRTT {
			probe = p.rtt
		}
		transit[p] = p.budget.TransitSeconds(size, probe)
		best = math.Min(best, transit[p])
	}
	selected := paths[:0]
	margin := s.r.reorder.config.Timeout.Seconds()
	for _, p := range paths {
		threshold := margin
		if p.bulkFiltered {
			threshold *= .8
		}
		p.bulkFiltered = len(paths) > 1 && transit[p] > best+threshold
		if !p.bulkFiltered {
			selected = append(selected, p)
		}
	}
	paths = selected
	earliest := math.Inf(1)
	available := s.availScratch[:0]
	for _, p := range paths {
		earliest = math.Min(earliest, ready[p])
		if ready[p] <= timestamp+.000001 {
			available = append(available, p)
		}
	}
	if len(available) == 0 {
		s.waitStart = now
		s.waiters = nil
		for _, p := range paths {
			if p.budget.next > timestamp && ready[p] <= earliest+.000001 {
				s.waiters = append(s.waiters, p.budget)
			}
		}
		hold := time.Duration(math.Max(0, earliest-timestamp) * float64(time.Second))
		// Which gate kept the earliest line from sending: its window (or tracked-packet cap), its rate clock, or its wire pacer.
		for _, p := range paths {
			if ready[p] > earliest+.000001 {
				continue
			}
			switch {
			case len(p.budget.pending) >= p.budget.pendingCap || p.budget.inflight+float64(size) > math.Max(float64(size), float64(p.budget.Window())):
				s.stats.BulkHoldByWindow++
			case p.pacer.ReadyAt(size+28+reserve, timestamp) > p.budget.next:
				s.stats.BulkHoldByWire++
			default:
				s.stats.BulkHoldByRate++
				s.stats.BulkHoldRateUS += uint64(hold / time.Microsecond)
			}
			break
		}
		s.stats.BulkHoldNoPathReady++
		s.stats.BulkHoldNoPathReadyUS += uint64(hold / time.Microsecond)
		return false, now.Add(hold), nil
	}
	minimum := math.Inf(1)
	for _, p := range available {
		minimum = math.Min(minimum, p.bulkFinish)
	}
	s.bulkClock = math.Max(s.bulkClock, minimum)
	sort.Slice(available, func(i, j int) bool {
		a, b := available[i], available[j]
		// A path that would deliver clearly sooner wins outright, whatever its
		// share of the load; small gaps stay with the fair split below.
		if gap := (ready[a] + transit[a]) - (ready[b] + transit[b]); math.Abs(gap) > arrivalGap(a, b) {
			return gap < 0
		}
		fa, fb := math.Max(a.bulkFinish, s.bulkClock), math.Max(b.bulkFinish, s.bulkClock)
		if fa != fb {
			return fa < fb
		}
		if ready[a]+transit[a] != ready[b]+transit[b] {
			return ready[a]+transit[a] < ready[b]+transit[b]
		}
		return a.endpoint.Compare(b.endpoint) < 0
	})
	f, err := s.flow(key, now)
	if err != nil {
		return false, now, err
	}
	s.noteFlowRate(f, len(payload), now)
	if f.stripeOn {
		// Striped: only the calm stripe set carries it, weighted by capacity and ramp.
		var wait time.Duration
		if available, wait = s.stripeAvailable(f, available, paths, ready, now, timestamp); available == nil {
			s.stats.BulkHoldStripe++
			return false, now.Add(wait), nil
		}
	}
	f.laneOn = false
	if f.laneHeavy && !f.stripeOn {
		// Fast lane: the whole flow rides the best line alone and the other line holds its reserve.
		if lane := s.fastLanePath(paths, ready, transit, now); lane != nil {
			if ready[lane] > timestamp+.000001 {
				s.stats.BulkHoldLane++
				wait := time.Duration((ready[lane] - timestamp) * float64(time.Second))
				return false, now.Add(max(wait, 100*time.Microsecond)), nil
			}
			available = append(available[:0], lane)
			f.laneOn = true
		}
	}
	if s.pinning && !f.stripeOn && !f.laneOn {
		chosen, at := s.pinChoose(f, paths, available, ready, timestamp)
		if chosen == nil {
			wait := time.Millisecond
			if at > timestamp {
				wait = time.Duration((at - timestamp) * float64(time.Second))
			}
			s.stats.BulkHoldPin++
			s.stats.BulkHoldPinUS += uint64(wait / time.Microsecond)
			return false, now.Add(wait), nil
		}
		reordered := []*receivePath{chosen}
		for _, p := range available {
			if p != chosen {
				reordered = append(reordered, p)
			}
		}
		available = reordered
	}
	if !f.stripeOn && !f.laneOn {
		var wait time.Duration
		if available, wait = s.copyGate(available, size, now, timestamp); available == nil {
			s.stats.BulkHoldCopyGate++
			return false, now.Add(wait), nil
		}
	}
	s.availScratch = available
	for _, p := range available {
		var frame []byte
		var err error
		frame, s.bodyScratch, err = s.stripedFrame(p, f.id, f.number, payload, s.bodyScratch)
		if err != nil {
			return false, now, err
		}
		if s.written(Datagram{Endpoint: p.endpoint, Frame: frame, Local: p.local, TrafficClass: outerTrafficClassForPath(payload, p)}, p, now, writer) {
			sequence := binary.BigEndian.Uint64(frame[37:])
			p.budget.Sent(sequence, len(frame), timestamp)
			p.budget.Tag(sequence, MissingPacket{f.id, f.number})
			p.bulkFinish = math.Max(p.bulkFinish, s.bulkClock) + float64(len(frame)+28)/s.bulkRate(f, p, now, timestamp, len(frame)+28)
			if !s.labMode {
				s.cacheRepair(MissingPacket{f.id, f.number}, payload, now, p)
			}
			s.bulkProtect(f, f.number, payload, p, now, writer)
			if f.number == math.MaxUint64 {
				f.exhausted = true
			} else {
				f.number++
			}
			f.last = now
			if f.lru == nil {
				f.lru = s.lru.PushBack(f)
				s.flows[key] = f
			} else {
				s.lru.MoveToBack(f.lru)
			}
			if len(s.flows) > 8192 {
				old := s.lru.Front().Value.(*sendFlow)
				delete(s.flows, old.key)
				s.lru.Remove(old.lru)
			}
			s.stats.PayloadPackets++
			s.stats.PayloadBytes += uint64(len(payload))
			s.stats.Copies++
			s.stats.StripedPackets++
			return true, now, nil
		}
	}
	s.stats.BulkHoldWrite++
	return false, now.Add(time.Millisecond), nil
}

// SetStrictDuplication makes duplicated bulk wait for its second copy to fit instead of falling
// back to parity: delivery then caps at the slower line, with every packet fully duplicated.
func (s *Sender) SetStrictDuplication(on bool) { s.strictDuplication = on }

// SetParityBothLines sends every parity frame on the line that carried the data as well as on the other line. The other
// line alone is slower by its RTT difference, so a lost packet on the fast line was repaired only after the reorder
// deadline; parity on the data line arrives with the data. The receiver keeps the first copy of each row.
func (s *Sender) SetParityBothLines(on bool) { s.parityBoth = on }

// SetRepairFastDup sends each repair request twice on the fastest line and each repair resend twice on its line, so
// one lost request or resend does not cost the held flow another round trip. It costs about the loss rate in extra bytes.
func (s *Sender) SetRepairFastDup(on bool) { s.repairFastDup = on }

// SetCompactFrames sends payload-kind frames in the compact wire form. Enable it only once every peer runs a build
// whose receiver expands compact frames.
func (s *Sender) SetCompactFrames(on bool) { s.compact = on }

// copyGate keeps duplicated bulk from outrunning its own protection. In duplicate mode every packet
// is meant to go out twice, but the second copy is refused when the other line's wire pacer is
// out of credit, and a packet sent once is exactly what duplication is there to prevent. So a
// first send waits until some other line can take its copy: delivery is then capped by the slower
// line, the documented price of duplication (a deliberate ceiling, see the asymmetric test), and
// every packet is protected. With no other usable line there is nothing to wait for.
func (s *Sender) copyGate(available []*receivePath, size int, now time.Time, timestamp float64) ([]*receivePath, time.Duration) {
	if !s.strictDuplication || s.labMode || s.lossTiered {
		return available, 0
	}
	paths := s.copyPaths(now, true)
	if len(paths) < 2 || s.protectionLevel(paths, now) != protectDuplicate {
		return available, 0
	}
	paths = s.fitPaths(paths, size)
	if len(paths) < 2 {
		return available, 0
	}
	earliest := math.Inf(1)
	kept := available[:0:0]
	for _, p := range available {
		best := math.Inf(1)
		for _, q := range paths {
			if q != p {
				best = math.Min(best, q.pacer.ReadyAt(size+28, timestamp))
			}
		}
		if best <= timestamp+.000001 {
			kept = append(kept, p)
		}
		earliest = math.Min(earliest, best)
	}
	if len(kept) > 0 {
		return kept, 0
	}
	wait := time.Duration(math.Max(0, earliest-timestamp) * float64(time.Second))
	if wait < 50*time.Microsecond {
		wait = 50 * time.Microsecond
	}
	return nil, wait
}

type PathSnapshot struct {
	Endpoint                                         netip.AddrPort
	Ready, Healthy                                   bool
	RTTMilliseconds, JitterMilliseconds              float64
	WireTX, WireRX, ProbeSent, ProbeAcked, ProbeLost uint64
	Policy                                           *PathPolicy
	Budget                                           map[string]any
	MTU                                              *MTUStats
	MTUAcks, MTUSkips                                uint64
	PolicyConfirmed                                  bool
	Suspect                                          bool
	BFD                                              map[string]any
	Local                                            int // client uplink index (socket slot)
	// Refused counts datagrams this line delivered that were refused, by MalformedKind name; nil when none.
	Refused map[string]uint64
}

func (s *Sender) Paths(now time.Time) []PathSnapshot {
	var out []PathSnapshot
	var wins uint64
	for _, p := range s.r.paths {
		wins += p.firstWins
	}
	for _, p := range s.r.paths {
		var policy *PathPolicy
		if p.policy != nil {
			copy := *p.policy
			policy = &copy
		}
		budget := p.budget.Stats()
		// Kept out of Stats so the reference vectors still compare field for field.
		budget["sack_reports"], budget["sack_lost"], budget["tail_lost"] = p.budget.sackReports, p.budget.sackLost, p.budget.tailLost
		budget["supervision"] = p.supervisionState(now)
		// 802.1CB latent error detection: a path that keeps delivering the second copy of
		// nearly everything is alive but slower than its peer, an error no loss counter sees.
		share := 0.
		if wins >= 1000 {
			share = float64(p.firstWins) / float64(wins)
		}
		budget["first_share"], budget["latent_error"] = share, wins >= 1000 && p.lateCopies >= 1000 && share < .02
		budget["first_wins"], budget["late_copies"], budget["skew_ms"], budget["skew_max_ms"] = p.firstWins, p.lateCopies, p.skewMS, p.skewMaxMS
		out = append(out, PathSnapshot{p.endpoint, p.ready, p.ready && now.Sub(p.last) < 3*time.Second, p.rtt * 1000, p.jitter * 1000, p.wireTX, p.wireRX, p.probeSent, p.probeAcked, p.probeLost, policy, budget, mtuStats(p), p.mtuAcks, p.mtuSkips, p.policyConfirmed, p.suspect, p.bfdStatus(now), p.local, p.malformedCounts()})
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Endpoint.Compare(out[j].Endpoint); c != 0 {
			return c < 0
		}
		return out[i].Local < out[j].Local
	})
	return out
}

func mtuStats(p *receivePath) *MTUStats {
	if p.mtu == nil {
		return nil
	}
	st := p.mtu.Stats()
	return &st
}

func isPayloadKind(frame []byte) bool {
	return len(frame) > 36 && (frame[36] == Data || frame[36] == DataCopy || frame[36] == Striped || frame[36] == StripedShort || frame[36] == Parity || frame[36] == ParityRS)
}

// arrivalGap is how much sooner one path must deliver before it overrides the fair
// split: more than the paths' jitter and a floor, so near-equal links still share.
func arrivalGap(a, b *receivePath) float64 {
	return math.Max(.02, 4*math.Max(a.jitter, b.jitter))
}

// stripedFrame seals one striped payload for target. The body is built in scratch (grown as needed and returned,
// since the sealed frame does not retain it): the 16-byte StripedShort header when the peer advertised it and the flow
// number and path epoch fit 32 bits, the 24-byte Striped header otherwise.
func (s *Sender) stripedFrame(target *receivePath, flow, number uint64, payload, scratch []byte) ([]byte, []byte, error) {
	short := s.r.shortStripedTo(target) && number <= math.MaxUint32 && target.txEpoch <= math.MaxUint32
	head := 24
	if short {
		head = 16
	}
	if cap(scratch) < head+len(payload) {
		scratch = make([]byte, head+len(payload))
	}
	body := scratch[:head+len(payload)]
	binary.BigEndian.PutUint64(body, flow)
	kind := Striped
	if short {
		binary.BigEndian.PutUint32(body[8:], uint32(target.txEpoch))
		binary.BigEndian.PutUint32(body[12:], uint32(number))
		kind = StripedShort
	} else {
		binary.BigEndian.PutUint64(body[8:], number)
		binary.BigEndian.PutUint64(body[16:], target.txEpoch)
	}
	copy(body[head:], payload)
	frame, err := s.r.codec.Encode(kind, body)
	return frame, scratch, err
}
