package bond

import (
	"sort"
	"testing"
	"time"
)

// stripedRecoverySim runs numbered bulk through striped lines, deleting the frames chosen by
// deleteIf (counted over Striped frames sent toward the server, from 1), stops the sender, lets
// recovery run, and returns the packet numbers that never arrived and the number delivered twice.
func stripedRecoverySim(t *testing.T, udp bool, deleteIf func(n int) bool, serverAsks ...bool) (missing []uint64, dup int, sent uint64, deleted int) {
	t.Helper()
	lineSimServerSender = len(serverAsks) > 0 && serverAsks[0]
	defer func() { lineSimServerSender = false }()
	s := newLineSim(t, []float64{50, 50}, []time.Duration{ms(15), ms(20)}, 1, 2, true)
	count := 0
	s.drop = func(toServer bool, d Datagram) bool {
		if !toServer || len(d.Frame) <= 36 || d.Frame[36] != Striped {
			return false
		}
		count++
		if deleteIf(count) {
			deleted++
			return true
		}
		return false
	}
	s.seqOn, s.seqUDP = true, udp
	s.run(3*time.Second, true, 0)
	// bulk stopped: repair and parity have time to finish. The product calls Maintenance every few
	// milliseconds, not every 250 ms, and the repair batch is per call.
	for end := s.now.Add(5 * time.Second); s.now.Before(end); {
		s.now = s.now.Add(5 * time.Millisecond)
		s.tick()
	}
	s.flush()
	for n := uint64(0); n < s.bulkSent; n++ {
		switch c := s.seqSeen[n]; {
		case c == 0:
			missing = append(missing, n)
		case c > 1:
			dup++
		}
	}
	var hi uint64
	for k := range s.seqSeen {
		if k > hi {
			hi = k
		}
	}
	t.Logf("distinct delivered %d, highest %d, bulkSent %d", len(s.seqSeen), hi, s.bulkSent)
	t.Logf("reorder %+v", s.sr.reorder.Stats())
	st := s.sender.Stats()
	t.Logf("sender repairs: %+v", st)
	sort.Slice(missing, func(i, j int) bool { return missing[i] < missing[j] })
	return missing, dup, s.bulkSent, deleted
}

// A striped packet is sent once. Losing one frame must still deliver every packet: the receiver
// has to ask for it back (SACK/repair) or rebuild it from parity, and the packet must not arrive twice.
func TestStripedSingleDeletionIsRecovered(t *testing.T) {
	for _, at := range []int{10, 700, 1500} {
		missing, dup, sent, deleted := stripedRecoverySim(t, false, func(n int) bool { return n == at })
		t.Logf("delete striped frame #%d: sent %d, deleted %d, missing %v, delivered twice %d", at, sent, deleted, missing, dup)
		if deleted != 1 {
			t.Fatalf("expected exactly one deletion, got %d (sent %d)", deleted, sent)
		}
		if len(missing) > 0 {
			t.Errorf("frame #%d deleted: %d packets never arrived: %v", at, len(missing), missing)
		}
		if dup > 0 {
			t.Errorf("%d packets delivered twice", dup)
		}
	}
}

// A burst of consecutive losses (an outage on one line for a few frames) must also be repaired.
func TestStripedBurstDeletionIsRecovered(t *testing.T) {
	missing, dup, sent, deleted := stripedRecoverySim(t, false, func(n int) bool { return n >= 700 && n < 711 })
	t.Logf("burst of 11 deleted: sent %d, deleted %d, missing %d, delivered twice %d", sent, deleted, len(missing), dup)
	if deleted != 11 {
		t.Fatalf("expected 11 deletions, got %d", deleted)
	}
	if len(missing) > 0 {
		first := missing
		if len(first) > 10 {
			first = first[:10]
		}
		t.Errorf("%d packets never arrived after an 11-frame burst, first %v", len(missing), first)
	}
	if dup > 0 {
		t.Errorf("%d packets delivered twice", dup)
	}
}

func TestStripedNoDeletionBaseline(t *testing.T) {
	missing, dup, sent, _ := stripedRecoverySim(t, false, func(int) bool { return false })
	t.Logf("no deletion: sent %d, missing %d %v, delivered twice %d", sent, len(missing), missing, dup)
	if len(missing) > 0 || dup > 0 {
		t.Errorf("baseline lost %d / duplicated %d with no deletion: the harness tail is not clean", len(missing), dup)
	}
}

// UDP has no repair cache: striped UDP is covered by parity alone. One lost frame in a group must
// come back; a long burst cannot (that is the design limit, logged, not asserted).
func TestStripedUDPSingleDeletionIsRecoveredByParity(t *testing.T) {
	for _, at := range []int{3000, 3001, 3002, 3003, 3004, 3005, 3006, 3007} {
		missing, _, sent, _ := stripedRecoverySim(t, true, func(n int) bool { return n == at })
		if len(missing) > 0 {
			t.Errorf("UDP, one striped frame #%d deleted (sent %d): %d packets never arrived: %v", at, sent, len(missing), missing)
		}
	}
	missing, _, sent, _ := stripedRecoverySim(t, true, func(n int) bool { return n >= 3000 && n < 3011 })
	t.Logf("UDP, striped, burst of 11 (design limit): sent %d, missing %d", sent, len(missing))
}

// A burst of lost frames while striping is on. The exit asks for the holes it sees (the
// receiver-driven repair layer), so the sim gives it its own Sender. Eleven and forty consecutive
// frames (about 1 and 2 ms of both 50 Mbit lines) must come back whole.
func TestStripedBurstWithReceiverRepairIsRecovered(t *testing.T) {
	for _, width := range []int{3, 11, 40} {
		missing, dup, sent, deleted := stripedRecoverySim(t, false, func(n int) bool { return n >= 3000 && n < 3000+width }, true)
		t.Logf("TCP, striped, burst of %d: sent %d, deleted %d, missing %d, twice %d", width, sent, deleted, len(missing), dup)
		if len(missing) > 0 || dup > 0 {
			t.Errorf("burst of %d: %d packets never arrived, %d delivered twice", width, len(missing), dup)
		}
	}
	// Longer bursts are logged, not asserted: the exit gives up on a packet after repairAttempts asks.
	missing, _, sent, _ := stripedRecoverySim(t, false, func(n int) bool { return n >= 3000 && n < 3200 }, true)
	t.Logf("TCP, striped, burst of 200 (limit, not asserted): sent %d, missing %d", sent, len(missing))
}
