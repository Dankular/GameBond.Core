package bond

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// lineSim drives the real client Sender against the real server Receiver on a virtual clock
// with per-uplink rate, one-way delay and optional jitter, like virtualAsymmetricThroughput,
// but as a reusable object so a test can run phases, add a line late, inject a rough line,
// drop frames, send game traffic beside bulk and read per-path frame counts by kind.
type lineSim struct {
	t       testing.TB
	cr, sr  *Receiver
	sender  *Sender
	now     time.Time
	server  netip.AddrPort
	src     []netip.AddrPort
	mbps    []float64
	delay   []time.Duration
	jitter  []time.Duration // alternate frames on a path get this much extra delay
	jn      []int
	freeTo  []time.Time
	freeFro []time.Time
	pending []delayedDatagram
	drop    func(toServer bool, d Datagram) bool
	policy  bool
	added   int

	// counters (reset by reset)
	kinds     [][256]int // frames sent toward the server, per path and kind
	wireBytes []uint64   // bytes put on each uplink's wire (frame + 28)
	delivered uint64
	perPath   []uint64
	gameSent  uint32
	gameGot   map[uint32]int
	gameFirst map[uint32]time.Time
	nextTick  time.Time
	gameNext  time.Time

	// numbered bulk: the first 8 payload bytes carry a counter so a test can tell which
	// packets arrived (seqOn), and how many were sent (bulkSent).
	seqOn    bool
	srv      *Sender // the exit's sender, when serverRepair is on: it asks for holes and answers repairs
	seqUDP   bool    // numbered packets are UDP (no repair cache, parity only) instead of TCP
	bulkSent uint64
	seqSeen  map[uint64]int
}

func newLineSim(t testing.TB, mbps []float64, delay []time.Duration, stripeMbps float64, initial int, policy bool) *lineSim {
	t.Helper()
	key, session := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16)
	cc, _ := NewCodec(key, session, "client")
	sc, _ := NewCodec(key, session, "server")
	cr, _ := NewReceiver(cc, 1400)
	sr, _ := NewReceiver(sc, 1400)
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
	var srv *Sender
	if lineSimServerSender {
		if srv, err = NewSender(sr, maxRate/4, maxRate*2); err != nil {
			t.Fatal(err)
		}
	}
	n := len(mbps)
	s := &lineSim{t: t, cr: cr, sr: sr, sender: sender, srv: srv, now: time.Unix(9000, 0), mbps: mbps, delay: delay, policy: policy,
		server:  netip.MustParseAddrPort("203.0.113.1:4433"),
		src:     make([]netip.AddrPort, n),
		jitter:  make([]time.Duration, n),
		jn:      make([]int, n),
		freeTo:  make([]time.Time, n),
		freeFro: make([]time.Time, n),
		gameGot: map[uint32]int{}, gameFirst: map[uint32]time.Time{},
	}
	for i := range s.src {
		s.src[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 5000)
	}
	s.reset()
	for i := 0; i < initial; i++ {
		s.addPath(i)
	}
	s.tickFor(2 * time.Second)
	s.run(10*time.Second, false, 0) // fine ticks let the probe RTT estimate converge
	return s
}

// lineSimServerSender, set before newLineSim, gives the exit its own Sender so it asks the client
// for packets it is missing (the receiver-driven repair layer a real exit has). It has to exist before
// the first path is accepted, so it cannot be switched on afterwards.
var lineSimServerSender bool

func (s *lineSim) reset() {
	n := len(s.mbps)
	s.kinds = make([][256]int, n)
	s.wireBytes = make([]uint64, n)
	s.perPath = make([]uint64, n)
	s.delivered = 0
}

// addPath adds uplink i (a new line joining), waits for it to be ready and applies policies.
func (s *lineSim) addPath(i int) {
	s.t.Helper()
	if err := s.cr.AddClientPath(i, s.server, s.now); err != nil {
		s.t.Fatal(err)
	}
	s.added++
	for k := 0; k < 40 && s.cr.ReadyPaths(s.now) < s.added; k++ {
		s.run(250*time.Millisecond, false, 0)
	}
	if s.cr.ReadyPaths(s.now) != s.added {
		s.t.Fatalf("only %d of %d uplinks ready", s.cr.ReadyPaths(s.now), s.added)
	}
	if s.policy {
		pol := make([]PathPolicy, len(s.mbps))
		for k, m := range s.mbps {
			pol[k] = PathPolicy{Role: Primary, UploadMbps: .95 * m, DownloadMbps: .95 * m}
		}
		if err := s.cr.SetClientLinkPolicies(pol, s.now); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *lineSim) tickFor(d time.Duration) {
	end := s.now.Add(d)
	for s.now.Before(end) {
		s.now = s.now.Add(250 * time.Millisecond)
		s.tick()
	}
}

func (s *lineSim) pathOf(toServer bool, d Datagram) int {
	if toServer {
		return d.Local
	}
	for i, a := range s.src {
		if a == d.Endpoint {
			return i
		}
	}
	return 0
}

func (s *lineSim) push(toServer bool, d Datagram, sentAt time.Time) {
	i := s.pathOf(toServer, d)
	if s.drop != nil && s.drop(toServer, d) {
		return
	}
	free := &s.freeTo[i]
	if !toServer {
		free = &s.freeFro[i]
	} else if len(d.Frame) > 36 {
		s.kinds[i][d.Frame[36]]++
		s.wireBytes[i] += uint64(len(d.Frame) + 28)
	}
	start := sentAt
	if free.After(start) {
		start = *free
	}
	ser := time.Duration(float64(len(d.Frame)+28) * 8 / (s.mbps[i] * 1e6) * float64(time.Second))
	*free = start.Add(ser)
	at := start.Add(ser).Add(s.delay[i])
	if s.jitter[i] > 0 {
		s.jn[i]++
		if s.jn[i]%2 == 0 {
			at = at.Add(s.jitter[i])
		}
	}
	s.pending = append(s.pending, delayedDatagram{at, toServer, d})
}

func (s *lineSim) drain(upTo time.Time) {
	for {
		idx := -1
		for i, it := range s.pending {
			if !it.at.After(upTo) && (idx == -1 || it.at.Before(s.pending[idx].at)) {
				idx = i
			}
		}
		if idx == -1 {
			return
		}
		it := s.pending[idx]
		s.pending = append(s.pending[:idx], s.pending[idx+1:]...)
		if it.toServer {
			res, err := s.sr.ReceiveOn(0, it.d.Frame, s.src[it.d.Local], it.at)
			if err != nil {
				s.t.Fatal(err)
			}
			for _, p := range res.Deliver {
				if len(p) == 100 && p[0] == 'G' {
					id := binary.BigEndian.Uint32(p[1:])
					s.gameGot[id]++
					if _, ok := s.gameFirst[id]; !ok {
						s.gameFirst[id] = it.at
					}
					continue
				}
				if s.seqOn && len(p) == 1000 {
					if s.seqSeen == nil {
						s.seqSeen = map[uint64]int{}
					}
					s.seqSeen[seqOf(p)]++
				}
				s.delivered += uint64(len(p))
				s.perPath[it.d.Local] += uint64(len(p))
			}
			if s.srv != nil {
				s.srv.Controls(res, it.at, func(w Datagram) error { s.push(false, w, it.at); return nil })
			}
			for _, r := range res.Send {
				s.push(false, r, it.at)
			}
		} else {
			local := -1
			for i, a := range s.src {
				if a == it.d.Endpoint {
					local = i
				}
			}
			if local < 0 {
				continue
			}
			res, err := s.cr.ReceiveOn(local, it.d.Frame, s.server, it.at)
			if err != nil {
				s.t.Fatal(err)
			}
			s.sender.Controls(res, it.at, func(w Datagram) error { s.push(true, w, it.at); return nil })
			for _, r := range res.Send {
				s.push(true, r, it.at)
			}
		}
	}
}

func (s *lineSim) tick() {
	co, _ := s.cr.Tick(s.now)
	for _, d := range co.Send {
		s.push(true, d, s.now)
	}
	so, _ := s.sr.Tick(s.now)
	if s.seqOn { // packets a reorder deadline releases come out of Tick, not out of a receive
		for _, p := range so.Deliver {
			if len(p) == 1000 {
				if s.seqSeen == nil {
					s.seqSeen = map[uint64]int{}
				}
				s.seqSeen[seqOf(p)]++
			}
		}
	}
	for _, d := range so.Send {
		s.push(false, d, s.now)
	}
	if err := s.sender.Maintenance(s.now, func(dg Datagram) error { s.push(true, dg, s.now); return nil }); err != nil {
		s.t.Fatal(err)
	}
	if s.srv != nil {
		if err := s.srv.Maintenance(s.now, func(dg Datagram) error { s.push(false, dg, s.now); return nil }); err != nil {
			s.t.Fatal(err)
		}
	}
	s.drain(s.now)
}

// run advances virtual time by d, sending bulk flat out when bulk is set and a 100-byte
// game packet every gameEvery (0: none), then drains what is in flight.
func (s *lineSim) run(d time.Duration, bulk bool, gameEvery time.Duration) {
	end := s.now.Add(d)
	writer := func(dg Datagram) error { s.push(true, dg, s.now); return nil }
	payload := make([]byte, 1000)
	if s.nextTick.Before(s.now) {
		s.nextTick = s.now
	}
	if gameEvery > 0 && s.gameNext.Before(s.now) {
		s.gameNext = s.now
	}
	for s.now.Before(end) {
		if !s.now.Before(s.nextTick) {
			s.tick()
			s.nextTick = s.now.Add(2 * time.Millisecond)
		}
		if gameEvery > 0 && !s.now.Before(s.gameNext) {
			g := make([]byte, 100)
			g[0] = 'G'
			s.gameSent++
			binary.BigEndian.PutUint32(g[1:], s.gameSent)
			if _, err := s.sender.Urgent(g, true, s.now, writer); err != nil {
				s.t.Fatal(err)
			}
			s.gameNext = s.now.Add(gameEvery)
		}
		next := s.nextTick
		if gameEvery > 0 && s.gameNext.Before(next) {
			next = s.gameNext
		}
		if bulk {
			if s.seqOn {
				payload = seqPacket(s.bulkSent, s.seqUDP) // fresh each time: a repair cache may keep the slice
			}
			ok, n, err := s.sender.Bulk(payload, "virtual", s.now, writer)
			if err != nil {
				s.t.Fatal(err)
			}
			if ok && s.seqOn {
				s.bulkSent++
			}
			s.drain(s.now)
			if ok {
				continue
			}
			if n.Before(next) {
				next = n
			}
		}
		if !next.After(s.now) {
			next = s.now.Add(10 * time.Microsecond)
		}
		s.now = next
		s.drain(s.now)
	}
}

func (s *lineSim) flush() {
	tail := s.now
	for _, it := range s.pending {
		if it.at.After(tail) {
			tail = it.at
		}
	}
	s.drain(tail)
}

func (s *lineSim) mbit(seconds float64) float64 { return float64(s.delivered) * 8 / seconds / 1e6 }

func (s *lineSim) cPath(i int) *receivePath {
	for _, p := range s.cr.paths {
		if p.local == i {
			return p
		}
	}
	return nil
}

// seqPacket is a 1000-byte IPv4 TCP data packet carrying counter n at offset 100. It has to look
// like TCP: the repair cache only keeps TCP (or everything in failover mode), so a payload of
// zeros could never be repaired and would make a recovery test meaningless.
func seqPacket(n uint64, udp bool) []byte {
	p := make([]byte, 1000)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], 1000)
	p[8], p[9] = 64, 6
	copy(p[12:], []byte{10, 78, 0, 10, 93, 184, 216, 34})
	binary.BigEndian.PutUint16(p[20:], 40000)
	binary.BigEndian.PutUint16(p[22:], 443)
	p[32] = 0x50
	p[33] = 0x10
	if udp {
		p[9] = 17
		binary.BigEndian.PutUint16(p[24:], 980) // UDP length
	}
	binary.BigEndian.PutUint64(p[100:], n)
	return p
}

func seqOf(p []byte) uint64 { return binary.BigEndian.Uint64(p[100:]) }

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

// (a) three lines of 10/50/100 Mbit with very different RTTs: striping uses them all.
func TestThreeLineStripeDeliversCombinedRate(t *testing.T) {
	rates := []float64{10, 50, 100}
	s := newLineSim(t, rates, []time.Duration{ms(40), ms(15), ms(5)}, 1, 3, true)
	s.run(4*time.Second, true, 0) // let the budgets climb
	s.reset()
	s.run(6*time.Second, true, 0)
	s.flush()
	got := s.mbit(6)
	t.Logf("three-line striped: %.1f Mbit/s of 160, per-path payload bytes %v, striped paths %d", got, s.perPath, s.sender.Stats().StripePaths)
	if got < 0.8*160 {
		t.Errorf("delivered %.1f Mbit/s, want >= %.1f (80%% of 160)", got, 0.8*160)
	}
	for i, m := range rates {
		if w := float64(s.wireBytes[i]) * 8 / 6 / 1e6; w > 1.05*m {
			t.Errorf("path %d put %.1f Mbit/s on a %.0f Mbit/s line", i, w, m)
		}
	}
	if s.kinds[0][Striped] == 0 {
		t.Error("slow path carried nothing")
	}
	t.Logf("striped frames per path %d/%d/%d", s.kinds[0][Striped], s.kinds[1][Striped], s.kinds[2][Striped])
}

// (b) game traffic with a slow third line: every packet on all three lines, delivered once,
// the slow copies counted as late copies.
func TestThreeLineGameDuplicatedOnAllLinesDeliveredOnce(t *testing.T) {
	s := newLineSim(t, []float64{10, 50, 100}, []time.Duration{ms(60), ms(15), ms(5)}, 1, 3, true)
	s.sender.EnableLossTracking(true)
	for _, p := range s.sr.paths {
		p.firstWins, p.lateCopies = 0, 0
	}
	s.reset()
	dupBase := s.sr.stats.Duplicates
	s.run(3*time.Second, false, 20*time.Millisecond) // game alone: under bulk load the pacer can refuse a copy
	s.run(500*time.Millisecond, false, 0)
	s.flush()
	sent := int(s.gameSent)
	for i := range s.kinds {
		if c := s.kinds[i][Data] + s.kinds[i][DataCopy]; c != sent {
			t.Errorf("path %d carried %d of %d game packets", i, c, sent)
		}
	}
	for id := uint32(1); id <= s.gameSent; id++ {
		if s.gameGot[id] != 1 {
			t.Fatalf("game packet %d delivered %d times", id, s.gameGot[id])
		}
	}
	// Each packet arrives three times: once delivered, twice discarded by the replay window.
	var late uint64
	for _, p := range s.sr.paths {
		late += p.copyLate
	}
	t.Logf("game packets %d, replay duplicates %d, late copies scored %d", sent, s.sr.stats.Duplicates-dupBase, late)
	if int(s.sr.stats.Duplicates-dupBase) < 2*sent {
		t.Errorf("duplicates discarded %d, want at least %d", s.sr.stats.Duplicates-dupBase, 2*sent)
	}
}

func roughSim(t *testing.T, n int) *lineSim {
	rates := []float64{12, 16, 20}[:n]
	delays := []time.Duration{ms(10), ms(12), ms(8)}[:n]
	return newLineSim(t, rates, delays, 1, n, true)
}

// (c) one rough line must not turn striping off for the calm ones; it gets game copies but no
// striped bulk while rough, and rejoins after its hold. Roughness here is an outside path
// hint (the same input the calm test reads) so it is exact; the jitter variant is below.
func TestThreeLineRoughPathDoesNotVetoStriping(t *testing.T) {
	s := roughSim(t, 3)
	s.run(3*time.Second, true, 20*time.Millisecond)
	if s.sender.StripedFlows() != 1 {
		t.Fatalf("not striped while all calm: %+v", s.sender.Stats())
	}
	s.sender.SetPathHint(0, true, s.now.Add(time.Hour), "rough")
	s.run(time.Second, true, 20*time.Millisecond) // settle
	s.reset()
	g0 := s.gameSent
	dups := s.sender.Stats().BulkDuplicates
	s.run(4*time.Second, true, 20*time.Millisecond)
	s.flush()
	if s.sender.StripedFlows() != 1 {
		t.Errorf("rough path 0 turned striping off for the calm paths (set size %d)", s.sender.Stats().StripePaths)
	}
	if d := s.sender.Stats().BulkDuplicates - dups; d > 50 {
		t.Errorf("bulk fell back to duplication (%d dups) with two calm paths left", d)
	}
	total := s.kinds[0][Striped] + s.kinds[1][Striped] + s.kinds[2][Striped]
	t.Logf("striped frames per path %d/%d/%d", s.kinds[0][Striped], s.kinds[1][Striped], s.kinds[2][Striped])
	if s.kinds[0][Striped]*20 > total {
		t.Errorf("rough path carried %d of %d striped frames", s.kinds[0][Striped], total)
	}
	if got, want := s.kinds[0][Data]+s.kinds[0][DataCopy], int(s.gameSent-g0); got != want {
		t.Errorf("rough path carried %d of %d game copies", got, want)
	}
	if s.kinds[1][Striped] == 0 || s.kinds[2][Striped] == 0 {
		t.Error("a calm path carried no bulk")
	}
	// Rejoin: the hint is gone, the path's own hold runs out, then it carries bulk again.
	s.sender.SetPathHint(0, false, time.Time{}, "")
	s.run(14*time.Second, true, 20*time.Millisecond)
	s.reset()
	s.run(3*time.Second, true, 20*time.Millisecond)
	s.flush()
	t.Logf("after rejoin striped frames per path %d/%d/%d", s.kinds[0][Striped], s.kinds[1][Striped], s.kinds[2][Striped])
	if s.kinds[0][Striped] == 0 {
		t.Error("path 0 did not rejoin the stripe set after its hold")
	}
}

// Same, with real jitter on one line instead of a hint: striping stays on over the calm pair.
func TestThreeLineJitteryPathDoesNotVetoStriping(t *testing.T) {
	s := roughSim(t, 3)
	s.run(3*time.Second, true, 0)
	s.jitter[0] = ms(80)
	s.run(2*time.Second, true, 0)
	if j := s.cPath(0).jitter; j <= stripeCalmJitter {
		t.Fatalf("test did not make path 0 rough: jitter %.1f ms", j*1000)
	}
	s.reset()
	s.run(3*time.Second, true, 0)
	s.flush()
	t.Logf("striped frames per path %d/%d/%d, striped flows %d", s.kinds[0][Striped], s.kinds[1][Striped], s.kinds[2][Striped], s.sender.StripedFlows())
	if s.sender.StripedFlows() != 1 {
		t.Error("a jittery line turned striping off for the calm lines")
	}
	if s.kinds[1][Striped] == 0 || s.kinds[2][Striped] == 0 {
		t.Error("a calm path carried no bulk")
	}
}

// (d) with fewer than two calm paths, bulk duplicates exactly as before: the same copies as
// a sender that never stripes, and no striped flow.
func TestThreeLineFewerThanTwoCalmFallsBackToDuplication(t *testing.T) {
	measure := func(stripe float64) (dups, skipped, packets uint64, striped int) {
		s := newLineSim(t, []float64{12, 16}, []time.Duration{ms(10), ms(12)}, stripe, 2, true)
		s.run(3*time.Second, true, 0)
		s.jitter[0] = ms(80)
		s.run(2*time.Second, true, 0)
		before := s.sender.Stats()
		s.run(3*time.Second, true, 0)
		after := s.sender.Stats()
		return after.BulkDuplicates - before.BulkDuplicates, after.BulkDupSkipped - before.BulkDupSkipped, after.PayloadPackets - before.PayloadPackets, s.sender.StripedFlows()
	}
	d1, k1, n1, striped := measure(1)
	d0, k0, n0, _ := measure(0)
	t.Logf("striping on: %d dup, %d skipped of %d; striping off: %d dup, %d skipped of %d", d1, k1, n1, d0, k0, n0)
	if striped != 0 {
		t.Error("still striping with one calm path")
	}
	if n1 == 0 || (d1+k1)*10 < n1*9 {
		t.Errorf("only %d of %d packets went down the duplication path", d1+k1, n1)
	}
	if d1 == 0 || float64(d1) < 0.8*float64(d0) || float64(d1) > 1.2*float64(d0) {
		t.Errorf("duplication differs from a non-striping sender: %d vs %d copies", d1, d0)
	}
}

// (e) a line that joins late ramps in instead of taking a full share at once.
func TestThreeLineNewPathRamps(t *testing.T) {
	s := newLineSim(t, []float64{10, 10, 10}, []time.Duration{ms(10), ms(10), ms(10)}, 1, 2, true)
	s.run(6*time.Second, true, 0)
	s.addPath(2)
	s.reset()
	s.run(1500*time.Millisecond, true, 0)
	early := s.wireBytes[2]
	if w := s.sender.stripeWeight(s.cPath(2), s.now); w >= .6 {
		t.Errorf("new path weight %.2f right after joining, want a small first share", w)
	}
	s.run(12*time.Second, true, 0)
	s.reset()
	s.run(1500*time.Millisecond, true, 0)
	late := s.wireBytes[2]
	if w := s.sender.stripeWeight(s.cPath(2), s.now); w != 1 {
		t.Errorf("weight %.2f after the ramp, want 1", w)
	}
	t.Logf("new path wire bytes in 1.5 s: early %d late %d", early, late)
	if late == 0 || float64(early) > 0.6*float64(late) {
		t.Errorf("new path not ramped: early %d late %d", early, late)
	}
}
