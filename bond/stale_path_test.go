package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestSilentServerPathsArePrunedWhileAnotherIsAlive(t *testing.T) {
	codec, err := NewCodec(bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16), "server")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewReceiver(codec, 1400)
	now := time.Unix(1000, 0)
	mk := func(port uint16, last time.Time) {
		p, err := r.newPath(0, netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), port), now)
		if err != nil {
			t.Fatal(err)
		}
		p.ready, p.last = true, last
	}
	mk(1, now.Add(-10*time.Minute))
	mk(2, now.Add(-3*time.Minute))
	mk(3, now.Add(-time.Second))
	r.pruneStalePaths(now)
	if len(r.paths) != 1 || r.stats.StalePathsPruned != 2 {
		t.Fatalf("paths=%d pruned=%d, want 1 and 2", len(r.paths), r.stats.StalePathsPruned)
	}
	// Full outage: nothing is alive, so nothing is dropped.
	later := now.Add(10 * time.Minute)
	r.pruneStalePaths(later)
	if len(r.paths) != 1 {
		t.Fatalf("outage emptied the table: %d", len(r.paths))
	}
}
