package heal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func sec(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }

// The cases of the original watchdog's decide() tests, with the same numbers.
func TestDecide(t *testing.T) {
	p := Policy{Failures: 6, MaxRepairs: 3, Window: 600 * time.Second}
	at := func(n ...int) []time.Time {
		var o []time.Time
		for _, v := range n {
			o = append(o, sec(v))
		}
		return o
	}
	for _, c := range []struct {
		name    string
		failed  int
		locked  bool
		repairs []time.Time
		now     time.Time
		want    Verdict
	}{
		{"waits below the threshold", 3, false, nil, sec(100), Wait},
		{"repairs at the threshold", 6, false, nil, sec(100), Recover},
		{"a lock blocks repair", 99, true, nil, sec(100), Locked},
		{"rate limited inside the window", 9, false, at(10, 20, 30), sec(100), Limited},
		{"window expiry frees it", 9, false, at(10, 20, 30), sec(1000), Recover},
	} {
		if got := Decide(c.failed, c.locked, c.repairs, c.now, p); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

type fakeThing struct {
	healthy   bool
	repairs   int
	dry       []bool
	repairErr error
	snaps     int
	snapErr   error
	locked    bool
}

func (f *fakeThing) component(p Policy) Component {
	return Component{
		Name: "exit",
		Probe: func(context.Context) error {
			if f.healthy {
				return nil
			}
			return errors.New("down")
		},
		Repair: func(_ context.Context, dry bool) error {
			f.repairs++
			f.dry = append(f.dry, dry)
			if f.repairErr == nil {
				f.healthy = true
			}
			return f.repairErr
		},
		Snapshot: func(context.Context) error { f.snaps++; return f.snapErr },
		Locked:   func(time.Time) bool { return f.locked },
		Policy:   p,
	}
}

func TestRepairsAfterEnoughFailuresThenRecovers(t *testing.T) {
	f := &fakeThing{}
	var e Engine
	e.Add(f.component(Policy{Failures: 3}))
	var last Outcome
	for i := 0; i < 3; i++ {
		last = e.Step(context.Background(), sec(i*5))[0]
	}
	if f.repairs != 1 || !last.Repaired || last.Verdict != Recover {
		t.Fatalf("repairs=%d last=%+v", f.repairs, last)
	}
	if o := e.Step(context.Background(), sec(20))[0]; o.Verdict != OK || o.Failed != 0 {
		t.Fatalf("not healthy after repair: %+v", o)
	}
}

func TestFewerFailuresThanThresholdOnlyWaits(t *testing.T) {
	f := &fakeThing{}
	var e Engine
	e.Add(f.component(Policy{Failures: 3}))
	for i := 0; i < 2; i++ {
		if o := e.Step(context.Background(), sec(i))[0]; o.Verdict != Wait {
			t.Fatalf("pass %d: %+v", i, o)
		}
	}
	if f.repairs != 0 {
		t.Fatal("repaired early")
	}
}

func TestLockBlocksRepairUntilReleased(t *testing.T) {
	f := &fakeThing{locked: true}
	var e Engine
	e.Add(f.component(Policy{Failures: 1}))
	if o := e.Step(context.Background(), sec(0))[0]; o.Verdict != Locked || f.repairs != 0 {
		t.Fatalf("%+v repairs=%d", o, f.repairs)
	}
	f.locked = false
	if o := e.Step(context.Background(), sec(5))[0]; o.Verdict != Recover || f.repairs != 1 {
		t.Fatalf("%+v repairs=%d", o, f.repairs)
	}
}

func TestFailedRepairsCountAgainstTheLimit(t *testing.T) {
	f := &fakeThing{repairErr: errors.New("compose failed")}
	var e Engine
	e.Add(f.component(Policy{Failures: 1, MaxRepairs: 2, Window: time.Hour}))
	var verdicts []Verdict
	for i := 0; i < 4; i++ {
		verdicts = append(verdicts, e.Step(context.Background(), sec(i))[0].Verdict)
	}
	if f.repairs != 2 || verdicts[2] != Limited || verdicts[3] != Limited {
		t.Fatalf("repairs=%d verdicts=%v: a repair that keeps failing must stop being retried", f.repairs, verdicts)
	}
	// After the window the engine tries again.
	if o := e.Step(context.Background(), sec(3700))[0]; o.Verdict != Recover {
		t.Fatalf("%+v", o)
	}
}

func TestSnapshotWhenHealthyLongEnoughAndRetriedWhenRefused(t *testing.T) {
	f := &fakeThing{healthy: true}
	var e Engine
	e.Add(f.component(Policy{GoodAfter: 100 * time.Second}))
	e.Step(context.Background(), sec(0))
	e.Step(context.Background(), sec(50))
	if f.snaps != 0 {
		t.Fatal("snapshot too early")
	}
	e.Step(context.Background(), sec(100))
	if f.snaps != 1 {
		t.Fatalf("snaps=%d", f.snaps)
	}
	e.Step(context.Background(), sec(150)) // timer restarted at 100
	if f.snaps != 1 {
		t.Fatal("snapshotted again too soon")
	}
	f.snapErr = errors.New("config not in default role")
	e.Step(context.Background(), sec(200))
	e.Step(context.Background(), sec(201)) // a refused snapshot does not restart the timer: retried at once
	if f.snaps != 3 {
		t.Fatalf("a refused snapshot must be retried; snaps=%d", f.snaps)
	}
}

func TestUnhealthyResetsTheGoodTimer(t *testing.T) {
	f := &fakeThing{healthy: true}
	var e Engine
	e.Add(f.component(Policy{GoodAfter: 100 * time.Second, Failures: 50}))
	e.Step(context.Background(), sec(0))
	f.healthy = false
	e.Step(context.Background(), sec(60))
	f.healthy = true
	e.Step(context.Background(), sec(110)) // healthy again, but only just: timer restarts here
	if f.snaps != 0 {
		t.Fatal("snapshotted a component that was unhealthy a moment ago")
	}
}

func TestDryRunIsPassedToRepair(t *testing.T) {
	f := &fakeThing{}
	e := Engine{DryRun: true}
	e.Add(f.component(Policy{Failures: 1}))
	e.Step(context.Background(), sec(0))
	if len(f.dry) != 1 || !f.dry[0] {
		t.Fatalf("dry flag not passed: %v", f.dry)
	}
}

func TestOneComponentPanickingDoesNotStopTheOthers(t *testing.T) {
	good := &fakeThing{healthy: true}
	var e Engine
	e.Add(Component{Name: "bad", Probe: func(context.Context) error { panic("boom") }, Repair: func(context.Context, bool) error { return nil }})
	g := good.component(Policy{})
	g.Name = "good"
	e.Add(g)
	out := e.Step(context.Background(), sec(0))
	if len(out) != 2 || out[0].Err == nil || !strings.Contains(out[0].Err.Error(), "boom") || out[1].Verdict != OK {
		t.Fatalf("%+v", out)
	}
}

func TestTickReportsTransitionsOnce(t *testing.T) {
	f := &fakeThing{locked: true}
	var e Engine
	e.Add(f.component(Policy{Failures: 1}))
	if msg := e.Tick(sec(0)); !strings.Contains(msg, "locked") {
		t.Fatalf("first: %q", msg)
	}
	if msg := e.Tick(sec(5)); msg != "" {
		t.Fatalf("a steady state was reported again: %q", msg)
	}
	f.locked = false
	if msg := e.Tick(sec(10)); !strings.Contains(msg, "repaired") {
		t.Fatalf("repair: %q", msg)
	}
}

// The original watchdog's lock tests.
func TestFileLocks(t *testing.T) {
	dir := t.TempDir()
	l := FileLocks{Dir: dir, TTL: 900 * time.Second}
	now := time.Now()
	if l.Active("ionos", now) {
		t.Fatal("no lock yet")
	}
	if err := os.WriteFile(filepath.Join(dir, "lock-all"), []byte("100.5"), 0o644); err != nil {
		t.Fatal(err)
	}
	at := func(s float64) time.Time { return time.Unix(0, int64(s*1e9)) }
	if !l.Active("ionos", at(200)) {
		t.Fatal("lock-all covers every component")
	}
	if l.Active("ionos", at(1100)) {
		t.Fatal("lock must expire after its TTL")
	}
	if err := os.WriteFile(filepath.Join(dir, "lock-ionos"), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if l.Active("apps", at(1100)) {
		t.Fatal("garbage in another lock must not hold apps")
	}
}

func TestFileLocksTakeAndRelease(t *testing.T) {
	l := FileLocks{Dir: filepath.Join(t.TempDir(), "state"), TTL: time.Minute}
	now := time.Now()
	if err := l.Take("apps", now); err != nil {
		t.Fatal(err)
	}
	if !l.Active("apps", now.Add(10*time.Second)) || l.Active("ionos", now) {
		t.Fatal("lock scope wrong")
	}
	if err := l.Release("apps"); err != nil || l.Active("apps", now) {
		t.Fatalf("release: %v", err)
	}
	if err := l.Release("apps"); err != nil {
		t.Fatalf("releasing a lock that is not held must not fail: %v", err)
	}
}
