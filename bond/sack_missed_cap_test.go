package bond

import "testing"

// A late packet landing inside a reported range splits it. At the cap that used to make 17 ranges, which the
// peer's decoder refused, so the whole feedback frame was lost.
func TestUnmissAtTheCapNeverBuildsAnOversizeReport(t *testing.T) {
	w := &sackWindow{}
	for i := 0; i < sackMissMax; i++ {
		w.miss(uint64(1000+i*100), 10)
	}
	if len(w.missed) != sackMissMax {
		t.Fatalf("setup: %d ranges", len(w.missed))
	}
	w.unmiss(1000 + 5*100 + 4) // lands in the middle of one range: splits it
	if len(w.missed) > sackMissMax {
		t.Fatalf("%d ranges after a split, cap is %d", len(w.missed), sackMissMax)
	}
	tail := encodeMissed(nil, w.missed)
	if _, ok := decodeMissed(tail); !ok {
		t.Fatal("the report built at the cap does not decode")
	}
}

func TestEncodeClampsAndDecodeToleratesOneExtraRange(t *testing.T) {
	var ranges []missRange
	for i := 0; i < sackMissMax+1; i++ {
		ranges = append(ranges, missRange{start: uint64(i * 100), n: 5})
	}
	if got, ok := decodeMissed(encodeMissed(nil, ranges)); !ok || len(got) != sackMissMax {
		t.Fatalf("encode must clamp to %d: ok=%v len=%d", sackMissMax, ok, len(got))
	}
	// A peer that sent 17 ranges (built by hand, as the old split did) must still be understood.
	raw := []byte{byte(len(ranges))}
	for _, m := range ranges {
		raw = append(raw, make([]byte, 12)...)
		_ = m
	}
	if got, ok := decodeMissed(raw); !ok || len(got) != len(ranges) {
		t.Fatalf("a 17-range report from the peer must decode: ok=%v len=%d", ok, len(got))
	}
}
