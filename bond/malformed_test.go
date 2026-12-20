package bond

import (
	"bytes"
	"testing"
)

// Every refused datagram is counted under why it was refused and on which line it arrived, and a damaged frame is told
// apart from one that arrived intact but is wrong.
func TestRefusedDatagramsAreCountedByKindAndLine(t *testing.T) {
	g, ep := receiverFor(t)
	good, err := g.c.Encode(Probe, bytes.Repeat([]byte{7}, 24))
	if err != nil {
		t.Fatal(err)
	}
	feed := func(frame []byte, line int) {
		if _, err := g.r.Receive(frame, ep[line], g.now); err != nil {
			t.Fatal(err)
		}
	}
	// Cut off in flight, on line 0.
	feed(good[:Overhead-5], 0)
	// Wrong magic, on line 0.
	bad := append([]byte(nil), good...)
	copy(bad, "XXXX")
	feed(bad, 0)
	// A bit flipped in the sealed payload, on line 1: it no longer authenticates.
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)-1] ^= 1
	feed(flipped, 1)
	// An intact, authenticated parity frame whose payload is too short for its kind, on line 1.
	g.receive(t, Parity, []byte{1, 2, 3}, ep[1])

	by := g.r.stats.MalformedBy
	for kind, want := range map[MalformedKind]uint64{MalformedShort: 1, MalformedMagic: 1, MalformedAuth: 1, MalformedPayloadSize: 1} {
		if by[kind] != want {
			t.Errorf("%s counted %d, want %d (all: %v)", kind, by[kind], want, by)
		}
	}
	p0, p1 := g.r.paths[pk(ep[0])], g.r.paths[pk(ep[1])]
	if got := p0.malformedCounts(); got["truncated"] != 1 || got["bad_magic"] != 1 || len(got) != 2 {
		t.Errorf("line 0 refusals %v", got)
	}
	if got := p1.malformedCounts(); got["authentication_failed"] != 1 || got["payload_size"] != 1 || len(got) != 2 {
		t.Errorf("line 1 refusals %v", got)
	}
	if !MalformedShort.DamagedInFlight() || !MalformedAuth.DamagedInFlight() || MalformedPayloadSize.DamagedInFlight() || MalformedFECRebuild.DamagedInFlight() {
		t.Error("the damaged-in-flight split is wrong")
	}
	if g.r.stats.MalformedSample[MalformedAuth] == "" {
		t.Error("no sample kept for the authentication failure")
	}
}
