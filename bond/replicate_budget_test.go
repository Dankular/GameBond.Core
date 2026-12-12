package bond

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestReplicateBudgetBurstsThenRefusesThenRefills(t *testing.T) {
	var b ReplicateBudget
	now := time.Unix(1000, 0)
	p := QueuedPacket{Payload: make([]byte, 1000)}
	b.Mark(&p, now)
	if p.Replicate {
		t.Fatal("off by default")
	}
	b.Set(0.1)
	n := 0
	for i := 0; i < 10; i++ {
		q := QueuedPacket{Payload: make([]byte, 1000)}
		b.Mark(&q, now)
		if q.Replicate {
			n++
		}
	}
	if n == 0 || n == 10 {
		t.Fatalf("expected a burst then refusals, got %d/10", n)
	}
	q := QueuedPacket{Payload: make([]byte, 1000)}
	b.Mark(&q, now.Add(time.Second))
	if !q.Replicate {
		t.Fatal("budget must refill")
	}
}

func TestSessionReplicatesDownstreamWithinBudget(t *testing.T) {
	s := &Session{options: SessionOptions{}}
	s.repl.Set(10)
	p := QueuedPacket{Payload: make([]byte, 200)}
	s.repl.Mark(&p, time.Now())
	if !p.Replicate {
		t.Fatal("session budget must mark downstream packets")
	}
}

// End to end through a real session with two paths: redundant_mode off (as bonding_mode requires), the downstream
// packet goes out once without ReplicateAllMbps and once per path with it.
func TestSessionReplicateAllWritesACopyPerPath(t *testing.T) {
	copies := func(mbps float64) int {
		f := newReceiverFixture(t)
		options := DefaultSessionOptions()
		options.InitialRate = 10
		options.Redundant = false
		options.ReplicateAllMbps = mbps
		s, err := NewSession(f.c.key[:], f.c.Session[:], options)
		if err != nil {
			t.Fatal(err)
		}
		var replies []Datagram
		writer := func(d Datagram) error { replies = append(replies, d); return nil }
		for i, ep := range []netip.AddrPort{f.endpoint, netip.MustParseAddrPort("127.0.0.1:1235")} {
			hello, _ := f.c.Encode(Hello, bytes.Repeat([]byte{byte(4 + i)}, 16))
			if err = s.UDP(hello, ep, f.now, writer); err != nil {
				t.Fatal(err)
			}
			challenge, _ := f.c.Decode(replies[len(replies)-1].Frame)
			reset, _ := f.c.Encode(Reset, challenge.Payload)
			if err = s.UDP(reset, ep, f.now, writer); err != nil {
				t.Fatal(err)
			}
		}
		if !s.TUN(reverseUDP(udpPacket(1234, 443, 0)), f.now) {
			t.Fatal("rejected")
		}
		n := 0
		for i := 0; i < 20 && n == 0; i++ {
			if _, err = s.Pump(f.now.Add(time.Duration(i)*20*time.Millisecond), func(d Datagram) error {
				if m, e := f.c.Decode(d.Frame); e == nil && (m.Header.Kind == Data || m.Header.Kind == DataCopy) {
					n++
				}
				return nil
			}, func([]byte) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	if got := copies(0); got > 1 {
		t.Fatalf("without the budget the packet must not be duplicated, got %d", got)
	}
	if got := copies(10); got != 2 {
		t.Fatalf("with the budget the packet must go out on both paths, got %d", got)
	}
}

func TestReplicateBudgetUnlimitedCopiesEverything(t *testing.T) {
	var b ReplicateBudget
	b.Set(-1)
	now := time.Now()
	for i := 0; i < 100000; i++ {
		p := QueuedPacket{Payload: make([]byte, 1400)}
		b.Mark(&p, now)
		if !p.Replicate {
			t.Fatalf("packet %d was not copied with no budget", i)
		}
	}
	if copied, limited := b.Stats(); copied != 100000 || limited != 0 {
		t.Fatalf("copied=%d limited=%d", copied, limited)
	}
	b.Set(0)
	p := QueuedPacket{Payload: []byte{1}}
	b.Mark(&p, now)
	if p.Replicate {
		t.Fatal("0 must turn it off again")
	}
}
