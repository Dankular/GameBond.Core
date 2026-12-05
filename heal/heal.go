// Package heal is a small, platform-neutral self-repair engine: something is probed, and when it stays unhealthy it
// is repaired, with limits so that a repair that does not work cannot turn into a loop.
//
// It replaces the per-host watchdog scripts. The engine knows nothing about Docker, nftables, SSH or adapters;
// callers describe each thing to keep healthy as a Component (how to probe it, how to repair it, optionally how to
// remember a known-good state and whether a deploy currently owns it) and the engine runs the same state machine
// for all of them:
//
//	healthy                -> remember how long; after GoodAfter, take a known-good snapshot
//	unhealthy, locked      -> do nothing (a deploy or a person owns it)
//	unhealthy < Failures   -> wait
//	unhealthy >= Failures  -> repair, at most MaxRepairs per Window (failed repairs count)
package heal

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Verdict is what the engine decided for an unhealthy component.
type Verdict string

const (
	OK      Verdict = "ok"
	Wait    Verdict = "wait"
	Locked  Verdict = "locked"
	Recover Verdict = "recover"
	Limited Verdict = "limited"
)

// Policy tunes one component; zero fields take the defaults below.
type Policy struct {
	Failures   int           // consecutive failed probes before a repair (default 6)
	GoodAfter  time.Duration // healthy this long before a snapshot is taken (default 5 min)
	MaxRepairs int           // repairs allowed per Window (default 3)
	Window     time.Duration // default 10 min
}

func (p Policy) withDefaults() Policy {
	if p.Failures <= 0 {
		p.Failures = 6
	}
	if p.GoodAfter <= 0 {
		p.GoodAfter = 5 * time.Minute
	}
	if p.MaxRepairs <= 0 {
		p.MaxRepairs = 3
	}
	if p.Window <= 0 {
		p.Window = 10 * time.Minute
	}
	return p
}

// Decide is the state machine's decision for an unhealthy component. It is pure so it can be tested exhaustively.
func Decide(failed int, locked bool, repairs []time.Time, now time.Time, p Policy) Verdict {
	p = p.withDefaults()
	if locked {
		return Locked
	}
	if failed < p.Failures {
		return Wait
	}
	recent := 0
	for _, t := range repairs {
		if now.Sub(t) < p.Window {
			recent++
		}
	}
	if recent >= p.MaxRepairs {
		return Limited
	}
	return Recover
}

// Component is one thing to keep healthy.
type Component struct {
	Name string
	// Probe returns nil when healthy. It must be bounded by ctx.
	Probe func(ctx context.Context) error
	// Repair restores health and returns nil only when the component is healthy again (it verifies itself). It
	// should be idempotent. With dryRun it only logs what it would do and returns nil.
	Repair func(ctx context.Context, dryRun bool) error
	// Snapshot, optional, records the current state as known-good. It is called once the component has been healthy
	// for Policy.GoodAfter, and again after each further GoodAfter. An error means "not worth keeping" and is retried.
	Snapshot func(ctx context.Context) error
	// Locked, optional, says that something else (a deploy) owns the component right now.
	Locked func(now time.Time) bool
	Policy Policy
}

// Outcome is what one pass did for one component.
type Outcome struct {
	Name        string
	Verdict     Verdict
	Failed      int // consecutive failed probes
	Repaired    bool
	Snapshotted bool
	Err         error // the probe/repair/snapshot error, if any
}

type entry struct {
	Component
	failed       int
	healthySince time.Time
	repairs      []time.Time
	lastReported string
}

// Engine runs a set of components. It is safe to Add while running.
type Engine struct {
	// DryRun makes repairs only report what they would do.
	DryRun bool
	// Log receives one line per notable event; nil discards.
	Log func(format string, args ...any)

	mu    sync.Mutex
	comps []*entry
}

// Add registers a component.
func (e *Engine) Add(c Component) {
	c.Policy = c.Policy.withDefaults()
	e.mu.Lock()
	e.comps = append(e.comps, &entry{Component: c})
	e.mu.Unlock()
}

func (e *Engine) logf(format string, args ...any) {
	if e.Log != nil {
		e.Log(format, args...)
	}
}

// Step runs one pass over every component. One component failing, hanging a probe or panicking never stops the
// others.
func (e *Engine) Step(ctx context.Context, now time.Time) []Outcome {
	e.mu.Lock()
	comps := append([]*entry(nil), e.comps...)
	e.mu.Unlock()
	out := make([]Outcome, 0, len(comps))
	for _, c := range comps {
		out = append(out, e.step(ctx, c, now))
	}
	return out
}

func (e *Engine) step(ctx context.Context, c *entry, now time.Time) (o Outcome) {
	o = Outcome{Name: c.Name}
	defer func() {
		if r := recover(); r != nil {
			o.Err = fmt.Errorf("panic: %v", r)
			e.logf("%s: %v", c.Name, o.Err)
		}
	}()
	if err := c.Probe(ctx); err == nil {
		c.failed = 0
		if c.healthySince.IsZero() {
			c.healthySince = now
		}
		o.Verdict = OK
		if c.Snapshot != nil && now.Sub(c.healthySince) >= c.Policy.GoodAfter {
			if serr := c.Snapshot(ctx); serr != nil {
				o.Err = serr
				e.logf("%s: not snapshotting: %v", c.Name, serr)
			} else {
				c.healthySince = now
				o.Snapshotted = true
			}
		}
		return o
	} else {
		o.Err = err
	}
	c.failed++
	c.healthySince = time.Time{}
	o.Failed = c.failed
	locked := c.Locked != nil && c.Locked(now)
	o.Verdict = Decide(c.failed, locked, c.repairs, now, c.Policy)
	switch o.Verdict {
	case Recover:
		e.logf("%s: unhealthy for %d checks (%v), repairing", c.Name, c.failed, o.Err)
		// Recorded before the attempt: a repair that fails still counts against the limit.
		c.repairs = append(c.repairs, now)
		c.repairs = trim(c.repairs, now, c.Policy.Window)
		if rerr := c.Repair(ctx, e.DryRun); rerr != nil {
			o.Err = rerr
			e.logf("%s: repair failed: %v", c.Name, rerr)
		} else {
			c.failed = 0
			o.Repaired = true
		}
	case Locked, Limited:
		e.logf("%s: unhealthy (%d), %s", c.Name, c.failed, o.Verdict)
	}
	return o
}

func trim(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < window {
			out = append(out, t)
		}
	}
	return out
}

// Tick runs one pass and returns a one-line summary of what changed since the last pass, "" when nothing did. It has
// the shape of a control-plane healer, so an Engine can be registered with one directly. A steady "wait" or "limited"
// is reported once, not every pass.
func (e *Engine) Tick(now time.Time) string {
	var msgs []string
	for _, o := range e.Step(context.Background(), now) {
		e.mu.Lock()
		var c *entry
		for _, x := range e.comps {
			if x.Name == o.Name {
				c = x
			}
		}
		e.mu.Unlock()
		msg := ""
		switch {
		case o.Repaired:
			msg = o.Name + " repaired"
		case o.Verdict == Recover && o.Err != nil:
			msg = fmt.Sprintf("%s repair failed: %v", o.Name, o.Err)
		case o.Verdict == Locked || o.Verdict == Limited:
			msg = fmt.Sprintf("%s unhealthy, %s", o.Name, o.Verdict)
		case o.Verdict == Wait && o.Failed == 1:
			msg = fmt.Sprintf("%s unhealthy: %v", o.Name, o.Err)
		}
		if c != nil && c.lastReported == msg {
			continue
		}
		if c != nil {
			c.lastReported = msg
		}
		if msg != "" {
			msgs = append(msgs, msg)
		}
	}
	return strings.Join(msgs, "; ")
}

// Run steps the engine every interval until ctx is done.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		e.Step(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
