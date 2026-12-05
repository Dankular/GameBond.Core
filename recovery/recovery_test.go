package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dankular/GameBond.Core/heal"
)

const primaryConf = `{"provisioning":{"mode":"primary"},"l2":{"bridge":{"address":"10.78.0.1/24"}}}`
const standbyConf = `{"provisioning":{"mode":"passthrough"},"l2":{"segment_remote_address":"10.79.0.1:1"}}`

func TestConfigOK(t *testing.T) {
	for _, c := range []struct {
		name, data, guard, mode string
		want                    bool
	}{
		{"guard present", `{"l2":{"bridge":{"address":"10.78.0.1/24"}}}`, "l2.bridge", "", true},
		{"guard absent", `{"l2":{"enabled":true,"segment_token_file":"/x"}}`, "l2.bridge", "", false},
		{"not json", "not json", "l2.bridge", "", false},
		{"no guard needed", `{"l2":{"enabled":true}}`, "", "", true},
		{"primary in primary role", primaryConf, "l2.bridge", "primary", true},
		{"standby config is not a primary's known-good", standbyConf, "l2.bridge", "primary", false},
		{"standby in passthrough role", standbyConf, "l2.segment_remote_address", "passthrough", true},
		{"primary config is not a standby's known-good", primaryConf, "l2.segment_remote_address", "passthrough", false},
		{"empty guarded value", `{"l2":{"bridge":{}}}`, "l2.bridge", "", false},
	} {
		if got := ConfigOK([]byte(c.data), c.guard, c.mode); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// host simulates one exit host over Remote: container health, files, systemd units.
type host struct {
	health       string // "healthy", "unhealthy", "running" or "" (container gone)
	files        map[string][]byte
	active       map[string]bool
	healsOnUp    int // the Nth compose up makes the container healthy; 0 = never
	ups          int
	calls        []string
	puts         []string
	started      []string
	composeError error
}

func newHost() *host {
	return &host{health: "unhealthy", files: map[string][]byte{}, active: map[string]bool{"gamebond-controlplane": true}}
}

func (h *host) Run(_ context.Context, ex ExitConfig, cmd string, stdin []byte, _ time.Duration) ([]byte, error) {
	h.calls = append(h.calls, cmd)
	switch {
	case strings.HasPrefix(cmd, "docker inspect"):
		if h.health == "" {
			return nil, errors.New("no such container")
		}
		return []byte(h.health + "\n"), nil
	case strings.HasPrefix(cmd, "cat > "):
		// "cat > 'W/x.gbtmp' && chmod ... && mv 'W/x.gbtmp' 'W/x'"
		i := strings.LastIndex(cmd, "mv ")
		target := strings.Trim(strings.Fields(cmd[i:])[2], "'")
		h.files[target] = stdin
		h.puts = append(h.puts, filepath.Base(target))
		return nil, nil
	case strings.HasPrefix(cmd, "cat "):
		data, ok := h.files[strings.Trim(strings.TrimPrefix(cmd, "cat "), "'")]
		if !ok {
			return nil, errors.New("no such file")
		}
		return data, nil
	case strings.Contains(cmd, "docker compose"):
		h.ups++
		if h.healsOnUp > 0 && h.ups >= h.healsOnUp {
			h.health = "healthy"
		}
		return nil, h.composeError
	case strings.HasPrefix(cmd, "systemctl is-active"):
		if h.active[strings.Trim(strings.Fields(cmd)[3], "'")] {
			return nil, nil
		}
		return nil, errors.New("inactive")
	case strings.HasPrefix(cmd, "systemctl stop"):
		h.active[strings.Trim(strings.Fields(cmd)[2], "'")] = false
		return nil, nil
	case strings.HasPrefix(cmd, "systemctl start"):
		u := strings.Trim(strings.Fields(cmd)[2], "'")
		h.active[u] = true
		h.started = append(h.started, u)
		return nil, nil
	}
	return nil, errors.New("unexpected command: " + cmd)
}

var testExit = ExitConfig{Name: "ionos", SSH: "root@x", Container: "gamebond-exit-server-1", Workdir: "/opt/gb/exit", Project: "gamebond-exit",
	Service: "server", ComposeFiles: []string{"compose.yaml", "compose.backbone.legacy.yaml"}, Config: "configs/server.json", Guard: "l2.bridge", DefaultMode: "primary"}

func manager(t *testing.T, h *host) *Manager {
	t.Helper()
	clock := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cfg := Config{Interval: 5, Failures: 6, GoodAfter: 300, MaxRecoveries: 3, Window: 600, LockTTL: 900, StateDir: t.TempDir(), HealthTimeout: 12, RecoverWait: 90,
		PauseUnits: []string{"gamebond-controlplane", "gb-role-arbiter"}, Exits: []ExitConfig{testExit}}
	return &Manager{Config: cfg, Remote: h, Now: func() time.Time { return clock }, Sleep: func(d time.Duration) { clock = clock.Add(d) }}
}

func (h *host) install(env, conf string) {
	h.files["/opt/gb/exit/deploy.env"] = []byte(env)
	h.files["/opt/gb/exit/configs/server.json"] = []byte(conf)
}

func TestHealthy(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	for state, ok := range map[string]bool{"healthy": true, "running": true, "unhealthy": false, "starting": false, "": false} {
		h.health = state
		if got := m.Healthy(context.Background(), testExit) == nil; got != ok {
			t.Errorf("%q: healthy=%v want %v", state, got, ok)
		}
	}
}

func TestSnapshotKeepsOnlyADefaultRoleConfig(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=a\n", primaryConf)
	if err := m.TakeSnapshot(context.Background(), testExit); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(m.SnapshotDir(testExit), "config.json"))
	if string(got) != primaryConf {
		t.Fatalf("snapshot = %q", got)
	}
	// The control plane demotes the exit on purpose: that config must not replace the known-good one.
	h.install("IMAGE=b\n", standbyConf)
	if err := m.TakeSnapshot(context.Background(), testExit); err == nil {
		t.Fatal("a demoted exit's config was accepted as known-good")
	}
	got, _ = os.ReadFile(filepath.Join(m.SnapshotDir(testExit), "config.json"))
	env, _ := os.ReadFile(filepath.Join(m.SnapshotDir(testExit), "deploy.env"))
	if string(got) != primaryConf || string(env) != "IMAGE=a\n" {
		t.Fatalf("known-good was overwritten: %q %q", got, env)
	}
}

func TestRecoverRestoresImageFirstAndLeavesTheConfigAlone(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	if err := m.TakeSnapshot(context.Background(), testExit); err != nil {
		t.Fatal(err)
	}
	h.install("IMAGE=broken\n", standbyConf) // a bad deploy, and a role chosen on purpose
	h.healsOnUp = 1
	if err := m.Recover(context.Background(), testExit, false); err != nil {
		t.Fatal(err)
	}
	if string(h.files["/opt/gb/exit/deploy.env"]) != "IMAGE=good\n" {
		t.Fatal("image/env not restored")
	}
	if string(h.files["/opt/gb/exit/configs/server.json"]) != standbyConf || strings.Join(h.puts, ",") != "deploy.env" {
		t.Fatalf("the live config was overwritten although the image fix was enough: puts=%v", h.puts)
	}
	if h.ups != 1 {
		t.Fatalf("compose ups = %d", h.ups)
	}
}

func TestRecoverRestoresTheConfigWhenTheImageWasNotEnough(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	if err := m.TakeSnapshot(context.Background(), testExit); err != nil {
		t.Fatal(err)
	}
	h.install("IMAGE=broken\n", `{"provisioning":{"mode":"passthrough"}}`)
	h.healsOnUp = 2 // only the second attempt works
	if err := m.Recover(context.Background(), testExit, false); err != nil {
		t.Fatal(err)
	}
	if string(h.files["/opt/gb/exit/configs/server.json"]) != primaryConf {
		t.Fatal("known-good config not restored in step 2")
	}
}

func TestRecoverPausesWatchdogsAndAlwaysStartsThemAgain(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	_ = m.TakeSnapshot(context.Background(), testExit)
	h.healsOnUp = 0 // never recovers
	err := m.Recover(context.Background(), testExit, false)
	if err == nil {
		t.Fatal("a recovery that did not work reported success")
	}
	if len(h.started) != 1 || h.started[0] != "gamebond-controlplane" || !h.active["gamebond-controlplane"] {
		t.Fatalf("control plane not restarted after a failed recovery: started=%v active=%v", h.started, h.active)
	}
	for _, c := range h.calls {
		if strings.Contains(c, "gb-role-arbiter") && strings.Contains(c, "systemctl stop") {
			t.Fatal("stopped a unit that was not active")
		}
	}
}

func TestRecoverDryRunTouchesNothing(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	_ = m.TakeSnapshot(context.Background(), testExit)
	h.calls, h.puts = nil, nil
	if err := m.Recover(context.Background(), testExit, true); err != nil {
		t.Fatal(err)
	}
	if len(h.calls) != 0 {
		t.Fatalf("dry run ran commands: %v", h.calls)
	}
}

func TestRecoverWithoutASnapshotFailsBeforeTouchingAnything(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	if err := m.Recover(context.Background(), testExit, false); err == nil || len(h.calls) != 0 {
		t.Fatalf("err=%v calls=%v", err, h.calls)
	}
}

func TestEnginePutsAnUnhealthyExitBackAfterTheConfiguredFailures(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	_ = m.TakeSnapshot(context.Background(), testExit)
	h.healsOnUp = 1
	var e heal.Engine
	for _, c := range m.Components() {
		e.Add(c)
	}
	now := time.Now()
	var last heal.Outcome
	for i := 0; i < 6; i++ {
		last = e.Step(context.Background(), now.Add(time.Duration(i)*5*time.Second))[0]
		if i < 5 && last.Verdict != heal.Wait {
			t.Fatalf("pass %d: %+v", i, last)
		}
	}
	if !last.Repaired || h.ups != 1 {
		t.Fatalf("last=%+v ups=%d", last, h.ups)
	}
}

func TestADeployLockStopsRepairs(t *testing.T) {
	h := newHost()
	m := manager(t, h)
	h.install("IMAGE=good\n", primaryConf)
	_ = m.TakeSnapshot(context.Background(), testExit)
	now := time.Now()
	if err := m.Locks().Take("all", now); err != nil { // deploy-exits.ps1 takes this
		t.Fatal(err)
	}
	m.Config.Failures = 1
	var e heal.Engine
	for _, c := range m.Components() {
		c.Policy.Failures = 1
		e.Add(c)
	}
	if o := e.Step(context.Background(), now)[0]; o.Verdict != heal.Locked || h.ups != 0 {
		t.Fatalf("%+v ups=%d", o, h.ups)
	}
}

func TestLoadConfigReadsTheExistingExitsJSON(t *testing.T) {
	c, err := LoadConfig(filepath.Join("testdata", "exits.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Exits) != 2 || c.Exits[0].Name != "ionos" || c.Exits[1].DefaultMode != "passthrough" || c.Failures != 6 || c.RecoverWait != 90 || len(c.PauseUnits) != 2 || c.Exits[0].Service != "server" {
		t.Fatalf("%+v", c)
	}
}

func TestLoadConfigRejectsAnIncompleteExit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "exits.json")
	_ = os.WriteFile(p, []byte(`{"exits":[{"name":"x","ssh":"root@x"}]}`), 0o644)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("an exit with no container/workdir was accepted")
	}
}
