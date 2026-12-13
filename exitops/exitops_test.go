package exitops

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fake is a scripted exit host: files, systemd units, container health.
type fake struct {
	files          map[string][]byte
	active         map[string]bool
	health         string
	labels         string // compose config_files label
	healOnUp       int    // compose up number that makes the container healthy (0 = never)
	ups            int
	broker         bool
	log            []string
	dropBridgeOnUp bool
}

func newFake() *fake {
	return &fake{files: map[string][]byte{}, active: map[string]bool{"gamebond-controlplane": true}, health: "healthy"}
}

func (f *fake) Run(_ context.Context, cmd string, stdin []byte, _ time.Duration) ([]byte, error) {
	f.log = append(f.log, cmd)
	switch {
	case strings.HasPrefix(cmd, "docker inspect") && strings.Contains(cmd, "config_files"):
		return []byte(f.labels + "\n"), nil
	case strings.HasPrefix(cmd, "docker inspect") && strings.Contains(cmd, "State.Pid"):
		return []byte("1234\n"), nil
	case strings.HasPrefix(cmd, "docker inspect") && strings.Contains(cmd, "{{end}}|"):
		return []byte(f.health + "|running\n"), nil
	case strings.HasPrefix(cmd, "docker inspect"):
		return []byte(f.health + "\n"), nil
	case strings.HasPrefix(cmd, "test -e"):
		return nil, nil
	case strings.HasPrefix(cmd, "pid="):
		if f.broker {
			return nil, nil
		}
		return nil, errors.New("refused")
	case strings.HasPrefix(cmd, "mkdir -p") && strings.Contains(cmd, "&& mv "):
		i := strings.LastIndex(cmd, "mv ")
		f.files[strings.Trim(strings.Fields(cmd[i:])[2], "'")] = stdin
		return nil, nil
	case strings.HasPrefix(cmd, "cat > "):
		i := strings.LastIndex(cmd, "mv ")
		f.files[strings.Trim(strings.Fields(cmd[i:])[2], "'")] = stdin
		return nil, nil
	case strings.HasPrefix(cmd, "cat "):
		d, ok := f.files[strings.Trim(strings.TrimPrefix(cmd, "cat "), "'")]
		if !ok {
			return nil, errors.New("no file")
		}
		return d, nil
	case strings.HasPrefix(cmd, "cp "):
		parts := strings.Fields(strings.ReplaceAll(cmd, "'", ""))
		// cp [-p] src dst [&& cp src dst]
		for i := 0; i < len(parts); i++ {
			if parts[i] == "cp" {
				j := i + 1
				if parts[j] == "-p" {
					j++
				}
				f.files[parts[j+1]] = f.files[parts[j]]
			}
		}
		return nil, nil
	case strings.Contains(cmd, "docker compose"):
		f.ups++
		if f.healOnUp > 0 && f.ups >= f.healOnUp {
			f.health = "healthy"
		} else if f.healOnUp > 0 {
			f.health = "unhealthy"
		}
		if f.dropBridgeOnUp && f.ups == 1 {
			f.files["/w/configs/server.json"] = []byte(`{"l2":{}}`)
		}
		return nil, nil
	case strings.HasPrefix(cmd, "systemctl is-active"):
		if f.active[strings.Trim(strings.Fields(cmd)[3], "'")] {
			return nil, nil
		}
		return nil, errors.New("inactive")
	case strings.HasPrefix(cmd, "systemctl stop"):
		f.active[strings.Trim(strings.Fields(cmd)[2], "'")] = false
		return nil, nil
	case strings.HasPrefix(cmd, "systemctl start"):
		f.active[strings.Trim(strings.Fields(cmd)[2], "'")] = true
		return nil, nil
	case strings.HasPrefix(cmd, "docker kill"), strings.HasPrefix(cmd, "docker restart"):
		return nil, nil
	}
	return nil, errors.New("unexpected: " + cmd)
}

var node = Node{Name: "ionos", Project: "gb", Workdir: "/w", Service: "server", Container: "c", ComposeFiles: []string{"compose.yaml"}, GuardedConfigs: []string{"configs/server.json"}}

func opts() Options {
	return Options{Image: "reg/gb:new", HealthWait: 10 * time.Second, Sleep: func(time.Duration) {}}
}

func TestSetEnvImage(t *testing.T) {
	if got := string(SetEnvImage([]byte("A=1\nGAMEBOND_IMAGE=old\n"), "x")); got != "A=1\nGAMEBOND_IMAGE=x\n" {
		t.Fatal(got)
	}
	if got := string(SetEnvImage([]byte("A=1\n"), "x")); got != "A=1\nGAMEBOND_IMAGE=x\n" {
		t.Fatal(got)
	}
}

func TestDeployUsesTheLiveComposeSetAndPausesWatchdogs(t *testing.T) {
	f := newFake()
	f.labels = "/w/compose.yaml,/w/compose.backbone.legacy.yaml"
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	f.files["/w/configs/server.json"] = []byte(`{"l2":{"bridge":{}}}`)
	hooked := false
	o := opts()
	o.AfterRecreate = func(context.Context) error { hooked = true; return nil }
	res, err := (&Deployer{Host: f}).Deploy(context.Background(), node, o)
	if err != nil {
		t.Fatal(err)
	}
	if string(f.files["/w/deploy.env"]) != "GAMEBOND_IMAGE=reg/gb:new\n" || res.Health != "healthy" || !hooked {
		t.Fatalf("%+v env=%q hook=%v", res, f.files["/w/deploy.env"], hooked)
	}
	var compose string
	for _, c := range f.log {
		if strings.Contains(c, "docker compose") {
			compose = c
		}
	}
	if !strings.Contains(compose, "compose.backbone.legacy.yaml") {
		t.Fatalf("overlay left out: %s", compose)
	}
	if len(res.Paused) != 1 || !f.active["gamebond-controlplane"] {
		t.Fatalf("watchdog not paused and resumed: %+v %v", res.Paused, f.active)
	}
}

func TestDeployRollsBackAnUnhealthyContainer(t *testing.T) {
	f := newFake()
	f.health = "unhealthy"
	f.healOnUp = 2 // the rollback recreate is the one that works
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	f.files["/w/configs/server.json"] = []byte(`{"l2":{"bridge":{}}}`)
	res, err := (&Deployer{Host: f}).Deploy(context.Background(), node, opts())
	if err == nil || !res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if string(f.files["/w/deploy.env"]) != "GAMEBOND_IMAGE=old\n" || res.Health != "healthy" {
		t.Fatalf("not rolled back: %q %s", f.files["/w/deploy.env"], res.Health)
	}
	if !f.active["gamebond-controlplane"] {
		t.Fatal("watchdog left stopped after a failed deploy")
	}
}

func TestDeployRestoresADroppedBridgeBlock(t *testing.T) {
	f := newFake()
	f.dropBridgeOnUp = true
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	orig := `{"l2":{"bridge":{"address":"10.78.0.1/24"}}}`
	f.files["/w/configs/server.json"] = []byte(orig)
	res, err := (&Deployer{Host: f}).Deploy(context.Background(), node, opts())
	if err != nil {
		t.Fatal(err)
	}
	if string(f.files["/w/configs/server.json"]) != orig || len(res.Restored) != 1 || f.ups != 2 {
		t.Fatalf("%+v cfg=%s ups=%d", res, f.files["/w/configs/server.json"], f.ups)
	}
}

func TestDeployDryRunChangesNothing(t *testing.T) {
	f := newFake()
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	o := opts()
	o.DryRun = true
	res, err := (&Deployer{Host: f}).Deploy(context.Background(), node, o)
	if err != nil || f.ups != 0 || string(f.files["/w/deploy.env"]) != "GAMEBOND_IMAGE=old\n" || f.active["gamebond-controlplane"] != true || len(res.Plan) == 0 {
		t.Fatalf("err=%v ups=%d res=%+v", err, f.ups, res)
	}
}

func TestRecoveryLock(t *testing.T) {
	var cmds []string
	h := hostFunc(func(c string) ([]byte, error) { cmds = append(cmds, c); return []byte("locked\n"), nil })
	rel, err := RecoveryLock{Host: h}.Take(context.Background())
	if err != nil || rel == nil {
		t.Fatal(err)
	}
	rel()
	if !strings.Contains(cmds[len(cmds)-1], "rm -f") {
		t.Fatal(cmds)
	}
	rel, _ = RecoveryLock{Host: hostFunc(func(string) ([]byte, error) { return nil, nil })}.Take(context.Background())
	if rel != nil {
		t.Fatal("lock reported although the watchdog is not installed")
	}
}

type hostFunc func(string) ([]byte, error)

func (h hostFunc) Run(_ context.Context, c string, _ []byte, _ time.Duration) ([]byte, error) {
	return h(c)
}

func TestDecideRole(t *testing.T) {
	p := RolePolicy{}
	for _, c := range []struct {
		mode     Role
		down, up int
		ok       bool
		want     RoleAction
	}{
		{Passthrough, 11, 0, false, RoleNone},
		{Passthrough, 12, 0, false, Promote},
		{Primary, 0, 9, true, RoleNone},
		{Primary, 0, 10, true, Demote},
		{Primary, 0, 10, false, RoleNone},
		{"weird", 99, 99, true, RoleNone},
	} {
		if got := DecideRole(c.mode, c.down, c.up, c.ok, p); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func arbiter(f *fake) *Arbiter {
	f.files["/w/live.json"] = []byte(`{"provisioning":{"mode":"passthrough"}}`)
	f.files["/w/primary.json"] = []byte(`{"provisioning":{"mode":"primary"}}`)
	f.files["/w/pass.json"] = []byte(`{"provisioning":{"mode":"passthrough"}}`)
	return &Arbiter{Host: f, Container: "c", Config: "/w/live.json", PrimaryCfg: "/w/primary.json", Passthrough: "/w/pass.json",
		PeerBroker: "10.0.0.1:9", Sleep: func(time.Duration) {}, Now: func() time.Time { return time.Unix(1000, 0) }}
}

func TestArbiterPromotesAfterTheBrokerStaysDown(t *testing.T) {
	f := newFake()
	a := arbiter(f)
	var msg string
	for i := 0; i < 12; i++ {
		msg = a.Tick(time.Now())
	}
	if !strings.Contains(msg, "promoted") || !strings.Contains(string(f.files["/w/live.json"]), `"primary"`) {
		t.Fatalf("msg=%q live=%s", msg, f.files["/w/live.json"])
	}
}

func TestArbiterRollsBackAPromotionThatIsNotHealthy(t *testing.T) {
	f := newFake()
	f.health = "unhealthy"
	a := arbiter(f)
	a.HealthyWait = 6 * time.Second
	var msg string
	for i := 0; i < 12; i++ {
		msg = a.Tick(time.Now())
	}
	if !strings.Contains(msg, "failed") || !strings.Contains(string(f.files["/w/live.json"]), `"passthrough"`) {
		t.Fatalf("msg=%q live=%s", msg, f.files["/w/live.json"])
	}
}

func TestArbiterRefusesAConfigInTheWrongMode(t *testing.T) {
	f := newFake()
	a := arbiter(f)
	f.files["/w/primary.json"] = []byte(`{"provisioning":{"mode":"passthrough"}}`)
	if err := a.SwitchTo(context.Background(), Primary); err == nil || !strings.Contains(string(f.files["/w/live.json"]), "passthrough") {
		t.Fatalf("err=%v", err)
	}
}

func TestArbiterDemotesWhenThePrimaryReturns(t *testing.T) {
	f := newFake()
	f.broker = true
	a := arbiter(f)
	f.files["/w/live.json"] = []byte(`{"provisioning":{"mode":"primary"}}`)
	var msg string
	for i := 0; i < 10; i++ {
		msg = a.Tick(time.Now())
	}
	if !strings.Contains(msg, "demoted") {
		t.Fatalf("msg=%q", msg)
	}
}

func TestIsStale(t *testing.T) {
	for name, want := range map[string]bool{
		"server.json.bak-1": true, "deploy.env.pre-deploy": true, "compose.yaml": false, "deploy.env": false,
		"local-server.json": false, "x.gbtmp": true, "server.json.arbiter-prev-1": false,
	} {
		if got := IsStale(name, true); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if IsStale("openvpn.bak", false) || !IsStale("gb-thing.old", false) {
		t.Error("system-dir rule")
	}
}

func TestImagesToRemoveKeepsRunningAndNewestOther(t *testing.T) {
	imgs := []Image{{"gamebond:1", "2026-01"}, {"gamebond:2", "2026-02"}, {"gamebond:3", "2026-03"}, {"gamebond:4", "2026-04"}}
	got := ImagesToRemove(imgs, "gamebond:2")
	if strings.Join(got, ",") != "gamebond:3,gamebond:1" {
		t.Fatalf("%v", got)
	}
}

func TestCleanupArchivesBeforeDeletingAndKeepsLiveFiles(t *testing.T) {
	var cmds []string
	h := hostFunc(func(c string) ([]byte, error) {
		cmds = append(cmds, c)
		switch {
		case strings.Contains(c, "docker ps"):
			return []byte("gamebond-exit-server-1\n"), nil
		case strings.Contains(c, "working_dir"):
			return []byte("/w\n"), nil
		case strings.HasPrefix(c, "find '/w/configs'"):
			return []byte("/w/configs/server.json\n/w/configs/server.json.bak-1\n"), nil
		case strings.Contains(c, "{{.Config.Image}}"):
			return []byte("gamebond:2\n"), nil
		case strings.Contains(c, "docker images"):
			return []byte("gamebond:1 2026-01\ngamebond:2 2026-02\ngamebond:3 2026-03\n"), nil
		}
		return nil, nil
	})
	r, err := Cleanup(context.Background(), h, false, time.Unix(0, 0))
	if err != nil || len(r.Files) != 1 || r.Files[0] != "/w/configs/server.json.bak-1" || r.Applied {
		t.Fatalf("%v %+v", err, r)
	}
	for _, c := range cmds {
		if strings.Contains(c, "rm ") || strings.Contains(c, "rmi") {
			t.Fatalf("dry run deleted: %s", c)
		}
	}
	r, err = Cleanup(context.Background(), h, true, time.Unix(0, 0))
	if err != nil || !r.Applied || r.Archive == "" || len(r.Images) != 1 || r.Images[0] != "gamebond:1" {
		t.Fatalf("%v %+v", err, r)
	}
	tarIdx := strings.Contains(cmds[len(cmds)-3], "tar -czf") || strings.Contains(cmds[len(cmds)-2], "tar -czf")
	if !tarIdx {
		t.Fatalf("no archive step before delete: %v", cmds[len(cmds)-3:])
	}
}

func TestDeployWritesManagedFilesAndRestoresThemOnRollback(t *testing.T) {
	f := newFake()
	f.health = "unhealthy"
	f.healOnUp = 2
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	f.files["/w/configs/server.json"] = []byte(`{"l2":{"bridge":{}},"old":true}`)
	o := opts()
	o.Files = []ManagedFile{
		{Path: "/w/configs/server.json", Data: []byte(`{"l2":{"bridge":{}},"new":true}`), Mode: "644"},
		{Path: "/w/secrets/wg.key", Data: []byte("key\n"), Mode: "600"},
	}
	res, err := (&Deployer{Host: f}).Deploy(context.Background(), node, o)
	if err == nil || !res.RolledBack {
		t.Fatalf("an unhealthy deploy must roll back: err=%v res=%+v", err, res)
	}
	if got := string(f.files["/w/configs/server.json"]); got != `{"l2":{"bridge":{}},"old":true}` {
		t.Fatalf("config not restored: %s", got)
	}
}

func TestDeployManagedFilesAreWrittenWhenHealthy(t *testing.T) {
	f := newFake()
	f.files["/w/deploy.env"] = []byte("GAMEBOND_IMAGE=old\n")
	f.files["/w/configs/server.json"] = []byte(`{"l2":{"bridge":{}}}`)
	o := opts()
	o.Files = []ManagedFile{{Path: "/w/secrets/wg.key", Data: []byte("key\n"), Mode: "600"}}
	if _, err := (&Deployer{Host: f}).Deploy(context.Background(), node, o); err != nil {
		t.Fatal(err)
	}
	if string(f.files["/w/secrets/wg.key"]) != "key\n" {
		t.Fatalf("managed file not written: %q", f.files["/w/secrets/wg.key"])
	}
}
