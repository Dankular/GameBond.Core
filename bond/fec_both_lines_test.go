package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// parityRun sends 16 distinct bulk packets under light loss with ParityBothLines set and returns the frames written.
func parityRun(t *testing.T, heat bool) ([][]byte, []sentFrame, *Sender) {
	t.Helper()
	f, s, a := senderFixture(t, 2)
	s.SetParityBothLines(true)
	if heat {
		for i := 0; i < 3; i++ {
			s.addLossHeat(f.now) // two parity rows per group
		}
	}
	p0 := f.r.paths[pk(a[0])]
	ts := f.r.seconds(f.now)
	p0.budget.lossSeen, p0.budget.lossAt, p0.budget.lossEWMA, p0.budget.lossEWSet = true, ts, 0.005, true
	var frames []sentFrame
	writer := func(d Datagram) error {
		pkt, err := f.c.Decode(d.Frame)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, sentFrame{pkt.Header.Kind, append([]byte(nil), pkt.Payload...), d.Endpoint})
		return nil
	}
	var originals [][]byte
	for i := 0; i < 16; i++ {
		payload := bytes.Repeat([]byte{byte(i + 1)}, 60+i*7)
		originals = append(originals, payload)
		for tries := 0; ; tries++ {
			if tries > 5000 {
				t.Fatal("bulk never sent")
			}
			now := f.now.Add(time.Duration(i*5+tries) * time.Millisecond)
			p0.budget.lossAt = f.r.seconds(now)
			if ok, _, err := s.Bulk(payload, "flow", now, writer); err != nil {
				t.Fatal(err)
			} else if ok {
				break
			}
		}
	}
	return originals, frames, s
}

// With ParityBothLines every parity frame also goes out on the line that carried the data. A packet lost in the second
// group is rebuilt from the parity of either line alone, and the two copies of a row never recover it twice.
func TestParityBothLinesProtectsTheDataLineWithoutTheOtherLine(t *testing.T) {
	for _, heat := range []bool{false, true} {
		originals, frames, s := parityRun(t, heat)
		perEndpoint := map[netip.AddrPort]int{}
		for _, fr := range frames {
			if fr.kind == Parity || fr.kind == ParityRS {
				perEndpoint[fr.to]++
			}
		}
		if len(perEndpoint) != 2 || s.Stats().ParityOnData == 0 {
			t.Fatalf("heat=%v: parity must travel on both lines, got %v (ParityOnData %d)", heat, perEndpoint, s.Stats().ParityOnData)
		}
		var lines []netip.AddrPort
		for ep := range perEndpoint {
			lines = append(lines, ep)
		}
		// keep: nil keeps every parity frame; otherwise only the parity sent on that line.
		deliver := func(lost int, keep *netip.AddrPort) (recovered uint64, delivered [][]byte) {
			g, ep := receiverFor(t)
			seen := 0
			for _, fr := range frames {
				if fr.kind == Striped {
					if seen == lost {
						seen++
						continue
					}
					seen++
				}
				if (fr.kind == Parity || fr.kind == ParityRS) && keep != nil && fr.to != *keep {
					continue
				}
				delivered = append(delivered, g.receive(t, fr.kind, fr.body, ep[0]).Deliver...)
			}
			return g.r.stats.FECRecovered, delivered
		}
		for lost := 8; lost < 16; lost++ {
			for i := range lines {
				got, delivered := deliver(lost, &lines[i])
				if got != 1 || len(delivered) != 16 {
					t.Fatalf("heat=%v lost %d: parity of line %v alone recovered %d, delivered %d of 16", heat, lost, lines[i], got, len(delivered))
				}
				for k, want := range originals {
					if !bytes.Equal(delivered[k], want) {
						t.Fatalf("heat=%v lost %d: packet %d differs", heat, lost, k)
					}
				}
			}
			if got, _ := deliver(lost, nil); got != 1 {
				t.Fatalf("heat=%v lost %d: with both lines' parity the packet was recovered %d times", heat, lost, got)
			}
		}
	}
}

// Off by default: parity stays on the other line only.
func TestParityStaysOnTheOtherLineByDefault(t *testing.T) {
	_, frames, s := sendProtected(t, 0.005, 16)
	perEndpoint := map[netip.AddrPort]int{}
	for _, fr := range frames {
		if fr.kind == Parity || fr.kind == ParityRS {
			perEndpoint[fr.to]++
		}
	}
	if len(perEndpoint) != 1 || s.Stats().ParityOnData != 0 {
		t.Fatalf("default must keep parity on one line, got %v (ParityOnData %d)", perEndpoint, s.Stats().ParityOnData)
	}
}
