package bond

import (
	"testing"
	"time"
)

func stallFixture() (*Receiver, *receivePath, time.Time, func(byte) []byte) {
	p := &receivePath{}
	r := &Receiver{paths: map[PathKey]*receivePath{{}: p}, outages: newOutageJournal()}
	return r, p, time.Unix(1000, 0), func(hears byte) []byte { return []byte{hears, bfdMultiplier, 100, 0, 0, 0, 0, 0} }
}

// A line is declared down only when its replies are missing AND this side was running to hear them. After this process
// itself did not run for a second, the line is not blamed for the silence: it gets a fresh detect window, and a line that
// really is dead is still found one detect time after the loop resumed.
func TestALineIsNotDeclaredDownForSilenceThisProcessCaused(t *testing.T) {
	r, p, t0, frame := stallFixture()
	r.noteRun(t0)
	r.bfdReceived(p, frame(1), t0)
	if !p.bfd.up {
		t.Fatal("line did not come up")
	}
	r.noteRun(t0.Add(time.Second)) // the process did not run for 1 s
	r.bfdEvaluate(p, t0.Add(time.Second))
	if !p.bfd.up || r.stats.LoopStalls != 1 || r.stats.LoopStallMaxMS < 999 {
		t.Fatal("line was declared down for this process's own stall", r.stats, p.bfd)
	}
	r.noteRun(t0.Add(time.Second + 40*time.Millisecond))
	r.bfdEvaluate(p, t0.Add(time.Second+40*time.Millisecond))
	if !p.bfd.up {
		t.Fatal("line fell inside its fresh detect window")
	}
	for ms := 90; ms <= 190; ms += 50 { // the loop keeps visiting; the line is really silent for a full detect time
		r.noteRun(t0.Add(time.Second + time.Duration(ms)*time.Millisecond))
		r.bfdEvaluate(p, t0.Add(time.Second+time.Duration(ms)*time.Millisecond))
	}
	if p.bfd.up || p.bfd.cause != "silence" {
		t.Fatal("a really silent line was not declared down after the stall", p.bfd)
	}
}

func TestAPeerThatStoppedHearingUsBecauseWeStalledDoesNotLengthenHoldDown(t *testing.T) {
	r, p, t0, frame := stallFixture()
	r.noteRun(t0)
	r.bfdReceived(p, frame(1), t0)
	r.noteRun(t0.Add(time.Second))
	r.bfdReceived(p, frame(0), t0.Add(time.Second)) // the peer gave up on us during our stall
	if p.bfd.up || p.bfd.cause != "local_stall" || p.bfd.flaps != 0 {
		t.Fatal("stall-caused failure was blamed on the line", p.bfd)
	}
	// With no stall, the same report is the line's fault and counts as a flap.
	r2, p2, t1, frame2 := stallFixture()
	r2.noteRun(t1)
	r2.bfdReceived(p2, frame2(1), t1)
	r2.noteRun(t1.Add(40 * time.Millisecond))
	r2.bfdReceived(p2, frame2(0), t1.Add(40*time.Millisecond))
	if p2.bfd.cause != "peer_not_hearing_us" || p2.bfd.flaps != 1 {
		t.Fatal("a one-way failure without a stall must still count", p2.bfd)
	}
}

// A loop that keeps stalling cannot hide a dead line: silence of bfdStallGraceMax is down whatever the loop was doing.
func TestRepeatedStallsCannotHideADeadLine(t *testing.T) {
	r, p, t0, frame := stallFixture()
	r.noteRun(t0)
	r.bfdReceived(p, frame(1), t0)
	now := t0
	for i := 0; i < 40 && p.bfd.up; i++ { // a visit every 200 ms: every visit is a stall
		now = now.Add(200 * time.Millisecond)
		r.noteRun(now)
		r.bfdEvaluate(p, now)
	}
	if p.bfd.up || now.Sub(t0) > bfdStallGraceMax+400*time.Millisecond {
		t.Fatal("a dead line stayed up behind repeated stalls", now.Sub(t0), p.bfd)
	}
}
