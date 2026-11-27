package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// Group fixtures: three lines 0,1,2. Group A (bit 0) is line 0, group B (bit 1) is lines 1 and 2.
const (
	groupA = 1 << 0
	groupB = 1 << 1
)

type groupFx struct {
	f      receiverFixture
	s      *Sender
	a      []netip.AddrPort
	frames map[netip.AddrPort]map[byte]int
	at     time.Time
}

func newGroupFx(t *testing.T) *groupFx {
	f, s, a := senderFixture(t, 3)
	s.lossTiered = false
	for i, ap := range a {
		f.r.paths[pk(ap)].local = i // the fixture is a server: give each line its own slot
	}
	g := &groupFx{f: f, s: s, a: a, frames: map[netip.AddrPort]map[byte]int{}, at: f.now}
	for _, ap := range a {
		g.frames[ap] = map[byte]int{}
	}
	s.SetPathGroups(0, groupA, false)
	s.SetPathGroups(1, groupB, false)
	s.SetPathGroups(2, groupB, false)
	return g
}

func (g *groupFx) writer() DatagramWriter {
	return func(d Datagram) error {
		if p, err := g.f.c.Decode(d.Frame); err == nil {
			g.frames[d.Endpoint][p.Header.Kind]++
		}
		return nil
	}
}

func (g *groupFx) live(skip *receivePath) {
	for _, p := range g.s.r.paths {
		if p != skip {
			p.last = g.at
		}
	}
}

func (g *groupFx) bulk(t *testing.T, n int) {
	payload := bytes.Repeat([]byte{7}, 1000)
	w := g.writer()
	for i := 0; i < n; i++ {
		for tries := 0; tries < 2000; tries++ {
			g.live(nil)
			if ok, _, err := g.s.Bulk(payload, "bulk", g.at, w); err != nil {
				t.Fatal(err)
			} else if ok {
				break
			}
			g.at = g.at.Add(time.Millisecond)
		}
		g.at = g.at.Add(time.Millisecond)
	}
}

func (g *groupFx) game(t *testing.T, n int) {
	w := g.writer()
	for i := 0; i < n; i++ {
		g.live(nil)
		if _, err := g.s.Urgent(bytes.Repeat([]byte{9}, 100), true, g.at, w); err != nil {
			t.Fatal(err)
		}
		g.at = g.at.Add(20 * time.Millisecond)
	}
}

func (g *groupFx) counts(kinds ...byte) [3]int {
	var out [3]int
	for i, ap := range g.a {
		for _, k := range kinds {
			out[i] += g.frames[ap][k]
		}
	}
	return out
}

// Game is bound to both groups (all three lines), bulk to group A only: game 5/5/5, bulk only on line 0.
func TestGroupsGameOnAllLinesBulkOnGroupA(t *testing.T) {
	g := newGroupFx(t)
	g.s.SetClassGroups(ClassGameplay, groupA|groupB)
	g.s.SetClassGroups(ClassBulk, groupA)
	g.game(t, 5)
	if c := g.counts(Data, DataCopy); c != [3]int{5, 5, 5} {
		t.Fatalf("game frames per line %v, want 5/5/5", c)
	}
	g.bulk(t, 30)
	if c := g.counts(Striped); c[0] == 0 || c[1] != 0 || c[2] != 0 {
		t.Fatalf("bulk frames per line %v, want only line 0", c)
	}
}

// Line 1 down: game uses the two live lines; bulk (bound to group B) follows group B's live line.
func TestGroupsFollowLiveLines(t *testing.T) {
	g := newGroupFx(t)
	g.s.SetClassGroups(ClassGameplay, groupA|groupB)
	g.s.SetClassGroups(ClassBulk, groupB)
	down := g.s.r.paths[pk(g.a[1])]
	down.ready = false
	g.game(t, 5)
	if c := g.counts(Data, DataCopy); c != [3]int{5, 0, 5} {
		t.Fatalf("game frames per line %v, want 5/0/5", c)
	}
	g.bulk(t, 30)
	if c := g.counts(Striped); c[0] != 0 || c[1] != 0 || c[2] == 0 {
		t.Fatalf("bulk frames per line %v, want only line 2", c)
	}
}

// A line outside the bulk group flagged alwaysCopy gets exactly one backbone copy of each bulk
// packet; unflagged it gets none.
func TestGroupsBackboneCopy(t *testing.T) {
	for _, flagged := range []bool{false, true} {
		g := newGroupFx(t)
		g.s.SetClassGroups(ClassBulk, groupA)
		g.s.SetPathGroups(2, groupB, flagged)
		g.bulk(t, 40)
		c := g.counts(Striped)
		want := 0
		if flagged {
			want = int(g.s.Stats().PayloadPackets)
		}
		if c[2] != want || c[1] != 0 || c[0] == 0 {
			t.Fatalf("flagged=%v: bulk frames per line %v, want line 2 = %d, line 1 = 0", flagged, c, want)
		}
		if flagged && int(g.s.Stats().BackboneCopies) != want {
			t.Fatalf("BackboneCopies %d, want %d", g.s.Stats().BackboneCopies, want)
		}
	}
}

// With no group set nothing changes: bulk still goes to several lines, role logic only.
func TestGroupsDefaultUnchanged(t *testing.T) {
	g := newGroupFx(t)
	for i := range g.a {
		g.s.SetPathGroups(i, 0, false)
	}
	g.bulk(t, 40)
	if c := g.counts(Striped); c[0] == 0 || c[1] == 0 {
		t.Fatalf("default bulk frames per line %v, want copies on several lines", c)
	}
}

// Timed arrival: a fast and a 120 ms line. The fast copy wins, the slow copy is counted as a
// late copy with its skew measured, and every packet is delivered once.
func TestGroupsTimedArrivalFastWinsSlowIsLate(t *testing.T) {
	s := newLineSim(t, []float64{20, 20}, []time.Duration{ms(10), ms(120)}, 0, 2, true)
	s.sender.EnableLossTracking(true)
	for _, p := range s.sr.paths {
		p.firstWins, p.lateCopies = 0, 0
	}
	s.reset()
	s.run(3*time.Second, true, 20*time.Millisecond)
	s.run(time.Second, false, 0)
	s.flush()
	var fast, slow *receivePath
	for _, p := range s.sr.paths {
		if p.endpoint == s.src[0] {
			fast = p
		} else {
			slow = p
		}
	}
	t.Logf("fast first %d late %d skew %.0f ms; slow first %d late %d skew %.0f ms (max %.0f); delivered %d of %d bytes",
		fast.firstWins, fast.lateCopies, fast.skewMS, slow.firstWins, slow.lateCopies, slow.skewMS, slow.skewMaxMS, s.delivered, s.sender.Stats().PayloadBytes)
	if fast.firstWins <= slow.firstWins || slow.lateCopies == 0 {
		t.Errorf("fast copy should win and slow copies count as late")
	}
	if slow.skewMS < 80 || slow.skewMS > 140 {
		t.Errorf("skew %.0f ms, want about 110", slow.skewMS)
	}
	for id := uint32(1); id <= s.gameSent; id++ {
		if s.gameGot[id] != 1 {
			t.Fatalf("game packet %d delivered %d times", id, s.gameGot[id])
		}
	}
	if s.delivered > s.sender.Stats().PayloadBytes {
		t.Errorf("delivered %d bytes of %d sent: a duplicate was delivered", s.delivered, s.sender.Stats().PayloadBytes)
	}
}

// Parity stays inside its group (here the bulk group, lines 0 and 1), and frames deleted from
// the data stream are rebuilt: every packet is delivered.
func TestGroupsParityStaysInGroupAndRebuildsLostFrames(t *testing.T) {
	s := newLineSim(t, []float64{12, 12, 12}, []time.Duration{ms(10), ms(10), ms(10)}, 1, 3, true)
	s.sender.SetPathGroups(0, groupA, false)
	s.sender.SetPathGroups(1, groupA, false)
	s.sender.SetPathGroups(2, groupB, false)
	s.sender.SetClassGroups(ClassBulk, groupA)
	n := 0
	s.drop = func(toServer bool, d Datagram) bool {
		if toServer && d.Local == 0 && len(d.Frame) > 36 && d.Frame[36] == Striped {
			n++
			return n == 500
		}
		return false
	}
	s.reset()
	payload0 := s.sender.Stats().PayloadBytes
	s.run(4*time.Second, true, 0)
	s.run(3*time.Second, false, 0)
	s.flush()
	sent := s.sender.Stats().PayloadBytes - payload0
	t.Logf("striped %v parity %v rs %v; FEC recovered %d; delivered %d of %d", [3]int{s.kinds[0][Striped], s.kinds[1][Striped], s.kinds[2][Striped]},
		[3]int{s.kinds[0][Parity], s.kinds[1][Parity], s.kinds[2][Parity]}, [3]int{s.kinds[0][ParityRS], s.kinds[1][ParityRS], s.kinds[2][ParityRS]}, s.sr.stats.FECRecovered, s.delivered, sent)
	if s.kinds[2][Striped]+s.kinds[2][Parity]+s.kinds[2][ParityRS] != 0 {
		t.Error("bulk or parity left the group")
	}
	if s.kinds[0][Parity]+s.kinds[1][Parity]+s.kinds[0][ParityRS]+s.kinds[1][ParityRS] == 0 {
		t.Error("no parity sent inside the group")
	}
	if s.sr.stats.FECRecovered+s.sr.stats.FECRecoveredRS == 0 {
		t.Error("no frame rebuilt from parity")
	}
	if s.delivered != sent {
		t.Errorf("delivered %d of %d payload bytes", s.delivered, sent)
	}
}
