package bond

import (
	"testing"
	"time"
)

func setBFD(p *receivePath, down bool) {
	p.bfd.seen, p.bfd.up, p.bfd.failed = true, !down, down
}

// While every line is BFD-down a repair may still be sent (sending and hoping beats silence), but it cannot have had a
// chance, so it must not use up one of the packet's repair attempts. Otherwise a full outage of a few hundred milliseconds
// burns all eight attempts on packets that would have been recovered the moment a line came back.
func TestRepairAttemptsAreNotSpentWhileEveryLineIsDown(t *testing.T) {
	f, s, a := senderFixture(t, 2)
	key := MissingPacket{Flow: 1, Number: 1}
	if err := s.Maintenance(f.now, func(Datagram) error { return nil }); err != nil { // the first call adopts the peer and clears the cache
		t.Fatal(err)
	}
	s.cacheRepair(key, tcpPacket("x"), f.now, f.r.paths[pk(a[0])])
	sent := 0
	writer := func(d Datagram) error { sent++; return nil }
	for _, k := range a {
		setBFD(f.r.paths[pk(k)], true)
	}
	now := f.now
	round := func() {
		now = now.Add(100 * time.Millisecond)
		for _, k := range a {
			f.r.paths[pk(k)].last = now
		}
		if s.repairs[key] == nil {
			t.Fatalf("repair entry gone at %v (sent %d, stats %+v)", now.Sub(f.now), sent, s.Stats())
		}
		s.repairs[key].sent, s.repairs[key].lost = 1, 0
		s.sackLoss(key, now)
		if err := s.Maintenance(now, writer); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		round()
	}
	if got := s.repairs[key].attempts; got >= repairAttempts {
		t.Fatalf("%d attempts used while no line was up (%d frames sent, %d unrecoverable)", got, sent, s.Stats().SackUnrecoverable)
	}
	if s.Stats().SackUnrecoverable != 0 {
		t.Fatalf("declared unrecoverable during an outage: %+v", s.Stats())
	}
	// A line comes back: the packet is still repairable, and this attempt counts.
	setBFD(f.r.paths[pk(a[1])], false)
	before := s.repairs[key].attempts
	round()
	if s.repairs[key].attempts != before+1 {
		t.Fatalf("attempts %d -> %d with a line up, want one more", before, s.repairs[key].attempts)
	}
}
