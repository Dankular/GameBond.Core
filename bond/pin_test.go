package bond

import "testing"

func TestFlowPinningSticksAndFastReroutes(t *testing.T) {
	f, s, a := senderFixture(t, 2)
	s.SetFlowPinning(true)
	s.EnableFailover(true)
	hits := map[string]int{}
	i := 0
	send := func(n int) {
		for k := 0; k < n; k++ {
			i++
			_, _, err := s.Bulk(steerPacket(), "pinned", f.now.Add(timeStep(i)), func(d Datagram) error { hits[d.Endpoint.String()]++; return nil })
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	send(30)
	if (hits[a[0].String()] == 0) == (hits[a[1].String()] == 0) {
		t.Fatalf("flow not pinned to exactly one path: %v", hits)
	}
	if s.Stats().FlowsPinned != 1 {
		t.Fatalf("pinned %d", s.Stats().FlowsPinned)
	}
	var pinned, other string
	if hits[a[0].String()] > 0 {
		pinned, other = a[0].String(), a[1].String()
	} else {
		pinned, other = a[1].String(), a[0].String()
	}
	// BFD marks the pinned path Down: the next packet goes to the backup.
	for _, p := range f.r.paths {
		if p.endpoint.String() == pinned {
			p.bfd = bfdState{seen: true, failed: true}
		}
	}
	before := hits[other]
	send(10)
	if hits[other] <= before || s.Stats().FastReroutes != 1 {
		t.Fatalf("no fast reroute: %v %+v", hits, s.Stats())
	}
}

// A pinned flow whose line is busy for a few milliseconds waits for it while the queue is shallow (keeps the flow in
// order) and spills to the idle line at once when the queue is backed up (one parked head packet must not stall every
// flow behind it).
func TestPinSpillsImmediatelyWhenQueueIsBackedUp(t *testing.T) {
	f, s, _ := senderFixture(t, 2)
	s.SetFlowPinning(true)
	if _, _, err := s.Bulk(steerPacket(), "pinned", f.now, func(Datagram) error { return nil }); err != nil {
		t.Fatal(err)
	}
	fl, err := s.flow("pinned", f.now)
	if err != nil || fl.pin == nil {
		t.Fatalf("flow not pinned: %v", err)
	}
	var paths []*receivePath
	for _, p := range f.r.paths {
		paths = append(paths, p)
	}
	var idle *receivePath
	for _, p := range paths {
		if p != fl.pin {
			idle = p
		}
	}
	ts := 100.0
	ready := map[*receivePath]float64{fl.pin: ts + .005, idle: ts}
	s.backlog = 0
	if got, _ := s.pinChoose(fl, paths, []*receivePath{idle}, ready, ts); got != nil {
		t.Fatal("a shallow queue must wait 5 ms for the pinned line")
	}
	s.backlog = pinBacklogSpill
	if got, _ := s.pinChoose(fl, paths, []*receivePath{idle}, ready, ts); got != idle {
		t.Fatal("a backed-up queue must spill to the idle line at once")
	}
}
