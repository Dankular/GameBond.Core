package bond

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fastRig struct {
	t      *testing.T
	r      *Receiver
	s      *Sender
	peer   *Codec
	p      *receivePath
	t0     time.Time
	now    time.Time
	sent   []Datagram
	write  DatagramWriter
	lastRx time.Time
}

// newFastRig builds a client receiver with fast supervision on one ready path. The peer advertises fastIv
// (0 = a peer that does not run fast supervision).
func newFastRig(t *testing.T, fastIv time.Duration) *fastRig {
	t.Helper()
	key, session := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16)
	cc, _ := NewCodec(key, session, "client")
	sc, _ := NewCodec(key, session, "server")
	r, err := NewReceiver(cc, 1400)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSender(r, 50, 100)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(9000, 0)
	if err := r.EnableFastBFD(FastBFD{Interval: time.Millisecond}, t0); err != nil {
		t.Fatal(err)
	}
	p := &receivePath{local: 0, endpoint: netip.MustParseAddrPort("203.0.113.1:4433"), ready: true, last: t0}
	r.paths[p.key()] = p
	rig := &fastRig{t: t, r: r, s: s, peer: sc, p: p, t0: t0, now: t0}
	rig.write = func(d Datagram) error { rig.sent = append(rig.sent, d); return nil }
	r.fastPublish(t0)
	rig.hear(fastIv, true)
	return rig
}

// hear delivers a BFD frame from the peer at the current time. heardUs: the peer says it hears us.
func (g *fastRig) hear(fastIv time.Duration, heardUs bool) {
	body := []byte{0, 3, 50, byte(fastIv / fastUnit), 0, 0, 0, 0}
	if heardUs {
		body[0] = 1 | fastHearsBit
	}
	g.p.last = g.now
	g.p.fast.noteRx(g.r.fast.origin, g.now)
	g.r.bfdReceived(g.p, body, g.now)
	g.lastRx = g.now
}

// run advances the clock in steps, stepping the monitor each time, and feeds a peer frame every `every`
// while `feed` is true. It returns the first time the path was at risk, if it was.
func (g *fastRig) run(d, step, every time.Duration, fastIv time.Duration, heardUs bool, feed bool) (riskAt time.Time) {
	end := g.now.Add(d)
	nextFeed := g.now
	for g.now.Before(end) {
		g.now = g.now.Add(step)
		if feed && !g.now.Before(nextFeed) {
			g.hear(fastIv, heardUs)
			nextFeed = g.now.Add(every)
		}
		g.r.fastPublish(g.now)
		if err := g.r.FastStep(g.now, g.write); err != nil {
			g.t.Fatal(err)
		}
		if riskAt.IsZero() && g.p.fast.risk.Load() {
			riskAt = g.now
		}
	}
	return riskAt
}

func TestFastBFDSteadyPathIsNotAtRisk(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	if at := g.run(200*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true); !at.IsZero() {
		t.Fatalf("steady 1 ms cadence flagged at risk at %v", at.Sub(g.t0))
	}
	if g.s.atRisk(g.p, g.now) {
		t.Fatal("sender sees a steady path as at risk")
	}
}

func TestFastBFDDetectsSilenceInMillisecondsNotTensOfThem(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	g.run(100*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true)
	silentFrom := g.lastRx
	at := g.run(40*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, false)
	if at.IsZero() {
		t.Fatal("a path silent for 40 ms was never flagged at risk")
	}
	if got := at.Sub(silentFrom); got > 6*time.Millisecond {
		t.Fatalf("flagged after %v of silence, want within a few intervals (<= 6 ms)", got)
	}
	// The slow tier (riskFloor, 150 ms) has not had time to act: this came from the fast tier alone.
	if !g.s.atRisk(g.p, at) {
		t.Fatal("Sender.atRisk ignores fast supervision")
	}
	if g.p.bfdDown() {
		t.Fatal("fast supervision must never declare the path down")
	}
}

func TestFastBFDToleratesJitterOnAJitteryLine(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	// Frames arrive every 1 ms and 3 ms alternately: a noisy line, not a failing one.
	gaps := []time.Duration{time.Millisecond, 3 * time.Millisecond}
	for i := 0; i < 400; i++ {
		g.run(gaps[i%2], 250*time.Microsecond, time.Hour, time.Millisecond, true, false)
		g.hear(time.Millisecond, true)
		if g.p.fast.risk.Load() {
			t.Fatalf("jitter 1-3 ms flagged at risk at frame %d", i)
		}
	}
}

func TestFastBFDClearsOnlyAfterAHoldOfGoodFrames(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	g.run(50*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true)
	if g.run(20*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, false).IsZero() {
		t.Fatal("setup: no risk after silence")
	}
	g.hear(time.Millisecond, true)
	g.run(time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true)
	if !g.p.fast.risk.Load() {
		t.Fatal("cleared on the first frame back; a flapping line would flap the duplication")
	}
	g.run(30*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true)
	if g.p.fast.risk.Load() {
		t.Fatal("still at risk long after the line recovered")
	}
}

func TestFastBFDPeerNotHearingUsIsAtRisk(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	// Frames keep arriving, but the peer reports it no longer hears us: the upload direction is failing.
	at := g.run(30*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, false, true)
	if at.IsZero() {
		t.Fatal("one-way loss (peer not hearing us) not flagged")
	}
	if at.Sub(g.t0) > 5*time.Millisecond {
		t.Fatalf("one-way loss flagged after %v", at.Sub(g.t0))
	}
}

func TestFastBFDIsInvisibleToAPeerThatIsNotFast(t *testing.T) {
	g := newFastRig(t, 0)
	if at := g.run(500*time.Millisecond, 250*time.Microsecond, 50*time.Millisecond, 0, true, false); !at.IsZero() {
		t.Fatal("a peer without fast supervision must keep the slow tiers only")
	}
	if len(g.sent) != 0 {
		t.Fatalf("sent %d fast frames to a peer that never advertised fast supervision", len(g.sent))
	}
}

func TestFastBFDFramesAreOrdinaryBFDFramesAtTheAdvertisedRate(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	g.run(100*time.Millisecond, 250*time.Microsecond, time.Millisecond, time.Millisecond, true, true)
	if n := len(g.sent); n < 90 || n > 110 {
		t.Fatalf("sent %d frames in 100 ms at 1 ms interval", n)
	}
	for _, d := range g.sent[:5] {
		pkt, err := g.peer.Decode(d.Frame)
		if err != nil {
			t.Fatalf("the peer cannot decode a fast frame: %v", err)
		}
		if pkt.Header.Kind != BFD || len(pkt.Payload) != bfdPayload || pkt.Payload[3] != byte(time.Millisecond/fastUnit) {
			t.Fatalf("kind %d payload %x", pkt.Header.Kind, pkt.Payload)
		}
	}
}

func TestEnableFastBFDRejectsOutOfRangeIntervals(t *testing.T) {
	r, _ := NewReceiver(fastTestCodec(t), 1400)
	for _, iv := range []time.Duration{0, 50 * time.Microsecond, 30 * time.Millisecond} {
		if err := r.EnableFastBFD(FastBFD{Interval: iv}, time.Unix(1, 0)); err == nil {
			t.Fatalf("interval %v accepted", iv)
		}
	}
	if err := r.EnableFastBFD(FastBFD{Interval: 500 * time.Microsecond}, time.Unix(1, 0)); err != nil {
		t.Fatalf("sub-millisecond interval refused: %v", err)
	}
}

func fastTestCodec(t *testing.T) *Codec {
	t.Helper()
	c, err := NewCodec(bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16), "client")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// RunFast on a real thread, sharing state with a loop that keeps feeding and publishing: run with -race.
func TestRunFastOnARealThread(t *testing.T) {
	g := newFastRig(t, time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	frames := 0
	write := func(Datagram) error { mu.Lock(); frames++; mu.Unlock(); return nil }
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = g.r.RunFast(ctx, time.Now, write, nil)
	}()
	// The "protocol loop": feed peer frames and publish, with the real clock, as the client loop does.
	end := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(end) {
		now := time.Now()
		g.p.last = now
		g.p.fast.noteRx(g.r.fast.origin, now)
		g.r.bfdReceived(g.p, []byte{1 | fastHearsBit, 3, 50, byte(time.Millisecond / fastUnit), 0, 0, 0, 0}, now)
		g.r.fastPublish(now)
		_ = g.p.fast.risk.Load()
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunFast did not stop after the context ended")
	}
	mu.Lock()
	defer mu.Unlock()
	if frames < 50 {
		t.Fatalf("monitor sent only %d fast frames in 150 ms at a 1 ms interval", frames)
	}
}
