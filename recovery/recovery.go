// Package recovery keeps GameBond exits alive from the outside. It is the Go form of tools/exit-recovery/watchdog.py:
// each exit becomes a heal.Component whose probe is "is the container healthy", whose repair puts the last
// known-good image and config back and recreates the container, and whose snapshot records that known-good state.
//
// It reads the same exits.json the Python watchdog used (seconds as plain numbers, same keys), so the sw01 unit can
// switch binaries without touching its configuration.
package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dankular/GameBond.Core/heal"
)

// ExitConfig is one exit, as in exits.json.
type ExitConfig struct {
	Name         string   `json:"name"`
	SSH          string   `json:"ssh"`
	SSHArgs      []string `json:"ssh_args"`
	Container    string   `json:"container"`
	Workdir      string   `json:"workdir"`
	Project      string   `json:"project"`
	Service      string   `json:"service"`
	ComposeFiles []string `json:"compose_files"`
	// Config is the exit's config file, relative to Workdir.
	Config string `json:"config"`
	// Roles change at runtime (the control plane promotes and demotes exits), so a config is only worth keeping as
	// known-good when it is the exit's normal role: provisioning.mode == DefaultMode and the Guard path is set
	// (l2.bridge for a primary, l2.segment_remote_address for a passthrough standby).
	DefaultMode string `json:"default_mode"`
	Guard       string `json:"guard"`
}

// Config is exits.json. Durations are seconds.
type Config struct {
	Interval      float64      `json:"interval"`
	Failures      int          `json:"failures"`
	GoodAfter     float64      `json:"good_after"`
	MaxRecoveries int          `json:"max_recoveries"`
	Window        float64      `json:"window"`
	LockTTL       float64      `json:"lock_ttl"`
	StateDir      string       `json:"state_dir"`
	HealthTimeout float64      `json:"health_timeout"`
	RecoverWait   float64      `json:"recover_wait"`
	PauseUnits    []string     `json:"pause_units"`
	Exits         []ExitConfig `json:"exits"`
}

// LoadConfig reads exits.json and fills the watchdog's defaults.
func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c := Config{Interval: 5, Failures: 6, GoodAfter: 300, MaxRecoveries: 3, Window: 600, LockTTL: 900,
		StateDir: "/var/lib/gb-recovery", HealthTimeout: 12, RecoverWait: 90,
		PauseUnits: []string{"gamebond-controlplane", "gb-role-arbiter"}}
	if err := json.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	for i := range c.Exits {
		e := &c.Exits[i]
		if e.Name == "" || e.SSH == "" || e.Container == "" || e.Workdir == "" || e.Project == "" || e.Config == "" {
			return Config{}, fmt.Errorf("%s: exit %d needs name, ssh, container, workdir, project and config", path, i)
		}
		if e.Service == "" {
			e.Service = "server"
		}
		if len(e.ComposeFiles) == 0 {
			e.ComposeFiles = []string{"compose.yaml"}
		}
	}
	return c, nil
}

func secs(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

// Remote runs a shell command on an exit's host.
type Remote interface {
	Run(ctx context.Context, ex ExitConfig, command string, stdin []byte, timeout time.Duration) ([]byte, error)
}

// SSHRemote runs commands over ssh with the exit's own options.
type SSHRemote struct{}

func (SSHRemote) Run(ctx context.Context, ex ExitConfig, command string, stdin []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append([]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=8"}, ex.SSHArgs...)
	cmd := exec.CommandContext(ctx, "ssh", append(args, ex.SSH, command)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("ssh %s: %w: %s", ex.Name, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// ConfigOK reports whether data is worth keeping as an exit's known-good config: it parses, it is in the exit's
// default role, and the guarded key (a dotted path) exists and is non-empty.
func ConfigOK(data []byte, guard, defaultMode string) bool {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	if defaultMode != "" {
		prov, _ := doc["provisioning"].(map[string]any)
		if mode, _ := prov["mode"].(string); mode != defaultMode {
			return false
		}
	}
	if guard == "" {
		return true
	}
	var node any = doc
	for _, part := range strings.Split(guard, ".") {
		m, ok := node.(map[string]any)
		if !ok {
			return false
		}
		if node, ok = m[part]; !ok {
			return false
		}
	}
	switch v := node.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return true
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Manager builds the components for a set of exits.
type Manager struct {
	Config Config
	Remote Remote
	Logf   func(format string, args ...any)
	// Now and Sleep are replaceable so tests need not wait.
	Now   func() time.Time
	Sleep func(time.Duration)
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) sleep(d time.Duration) {
	if m.Sleep != nil {
		m.Sleep(d)
		return
	}
	time.Sleep(d)
}

// Locks are the deploy locks shared with deploy-exits.ps1.
func (m *Manager) Locks() heal.FileLocks {
	return heal.FileLocks{Dir: m.Config.StateDir, TTL: secs(m.Config.LockTTL)}
}

// Components returns one heal.Component per configured exit.
func (m *Manager) Components() []heal.Component {
	var out []heal.Component
	locks := m.Locks()
	policy := heal.Policy{Failures: m.Config.Failures, GoodAfter: secs(m.Config.GoodAfter), MaxRepairs: m.Config.MaxRecoveries, Window: secs(m.Config.Window)}
	for _, ex := range m.Config.Exits {
		ex := ex
		out = append(out, heal.Component{
			Name:     ex.Name,
			Probe:    func(ctx context.Context) error { return m.Healthy(ctx, ex) },
			Snapshot: func(ctx context.Context) error { return m.TakeSnapshot(ctx, ex) },
			Repair:   func(ctx context.Context, dry bool) error { return m.Recover(ctx, ex, dry) },
			Locked:   func(now time.Time) bool { return locks.Active(ex.Name, now) },
			Policy:   policy,
		})
	}
	return out
}

// Healthy probes the exit's container: healthy (or, without a health check, running).
func (m *Manager) Healthy(ctx context.Context, ex ExitConfig) error {
	cmd := fmt.Sprintf("docker inspect %s --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}'", shq(ex.Container))
	out, err := m.Remote.Run(ctx, ex, cmd, nil, secs(m.Config.HealthTimeout))
	if err != nil {
		return err
	}
	if state := strings.TrimSpace(string(out)); state != "healthy" && state != "running" {
		return fmt.Errorf("container is %q", state)
	}
	return nil
}

func (m *Manager) fetch(ctx context.Context, ex ExitConfig, rel string) ([]byte, error) {
	return m.Remote.Run(ctx, ex, "cat "+shq(ex.Workdir+"/"+rel), nil, secs(m.Config.HealthTimeout))
}

// SnapshotDir is where an exit's known-good files are kept.
func (m *Manager) SnapshotDir(ex ExitConfig) string {
	return filepath.Join(m.Config.StateDir, ex.Name, "good")
}

// TakeSnapshot records the exit's deploy.env and config as known-good, if the config is in the exit's default role.
// A nil error means they are now (still) the known-good state.
func (m *Manager) TakeSnapshot(ctx context.Context, ex ExitConfig) error {
	env, err := m.fetch(ctx, ex, "deploy.env")
	if err != nil || len(env) == 0 {
		return fmt.Errorf("deploy.env unavailable: %v", err)
	}
	conf, err := m.fetch(ctx, ex, ex.Config)
	if err != nil || len(conf) == 0 {
		return fmt.Errorf("%s unavailable: %v", ex.Config, err)
	}
	if !ConfigOK(conf, ex.Guard, ex.DefaultMode) {
		return fmt.Errorf("config is not in the default role (%s=%s, guard %s)", "provisioning.mode", ex.DefaultMode, ex.Guard)
	}
	dir := m.SnapshotDir(ex)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	oldEnv, _ := os.ReadFile(filepath.Join(dir, "deploy.env"))
	oldConf, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if bytes.Equal(oldEnv, env) && bytes.Equal(oldConf, conf) {
		return nil
	}
	for name, data := range map[string][]byte{"deploy.env": env, "config.json": conf, "taken": []byte(fmt.Sprint(m.now().Unix()))} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	m.logf("%s: known-good snapshot updated", ex.Name)
	return nil
}

func (m *Manager) put(ctx context.Context, ex ExitConfig, rel string, data []byte) error {
	target := shq(ex.Workdir + "/" + rel)
	tmp := shq(ex.Workdir + "/" + rel + ".gbtmp")
	cmd := fmt.Sprintf("cat > %[1]s && chmod --reference=%[2]s %[1]s && mv %[1]s %[2]s", tmp, target)
	if _, err := m.Remote.Run(ctx, ex, cmd, data, secs(m.Config.HealthTimeout)*2); err != nil {
		return fmt.Errorf("write %s: %w", rel, err)
	}
	return nil
}

// Recover puts the last known-good state back and recreates the container. Step 1 restores only the image/env,
// because the live config may be in a role the control plane chose on purpose; step 2, only if that did not help,
// restores the default-role config too. The control plane and role arbiter are stopped for the duration so they
// cannot fight the repair, and started again afterwards even if it fails.
func (m *Manager) Recover(ctx context.Context, ex ExitConfig, dryRun bool) (err error) {
	dir := m.SnapshotDir(ex)
	env, e1 := os.ReadFile(filepath.Join(dir, "deploy.env"))
	conf, e2 := os.ReadFile(filepath.Join(dir, "config.json"))
	if e1 != nil || e2 != nil {
		return fmt.Errorf("no known-good snapshot yet, cannot recover")
	}
	var files []string
	for _, f := range ex.ComposeFiles {
		files = append(files, "-f "+shq(ex.Workdir+"/"+f))
	}
	compose := fmt.Sprintf("docker compose --project-name %s --env-file %s %s up -d --no-deps --force-recreate %s",
		shq(ex.Project), shq(ex.Workdir+"/deploy.env"), strings.Join(files, " "), shq(ex.Service))
	if dryRun {
		m.logf("%s: DRY RUN would pause %s, restore known-good env (then config if needed), run: %s", ex.Name, strings.Join(m.Config.PauseUnits, ","), compose)
		return nil
	}
	var paused []string
	defer func() {
		for _, unit := range paused {
			if _, serr := m.Remote.Run(context.Background(), ex, "systemctl start "+shq(unit), nil, 30*time.Second); serr != nil {
				m.logf("%s: could not restart %s: %v", ex.Name, unit, serr)
			}
		}
	}()
	for _, unit := range m.Config.PauseUnits {
		if _, aerr := m.Remote.Run(ctx, ex, "systemctl is-active --quiet "+shq(unit), nil, 15*time.Second); aerr == nil {
			if _, serr := m.Remote.Run(ctx, ex, "systemctl stop "+shq(unit), nil, 30*time.Second); serr != nil {
				m.logf("%s: could not stop %s: %v", ex.Name, unit, serr)
				continue
			}
			paused = append(paused, unit)
		}
	}
	for _, step := range []struct {
		name      string
		putConfig bool
	}{{"image+env", false}, {"image+env+config", true}} {
		if err := m.put(ctx, ex, "deploy.env", env); err != nil {
			return err
		}
		if step.putConfig {
			if err := m.put(ctx, ex, ex.Config, conf); err != nil {
				return err
			}
		}
		// A failing compose is not fatal here: the health wait below decides whether the step worked.
		if _, cerr := m.Remote.Run(ctx, ex, "cd "+shq(ex.Workdir)+" && "+compose, nil, 120*time.Second); cerr != nil {
			m.logf("%s: compose up after restoring %s: %v", ex.Name, step.name, cerr)
		}
		deadline := m.now().Add(secs(m.Config.RecoverWait))
		for m.now().Before(deadline) {
			if m.Healthy(ctx, ex) == nil {
				m.logf("%s: recovered after restoring %s", ex.Name, step.name)
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			m.sleep(3 * time.Second)
		}
		m.logf("%s: still unhealthy after restoring %s", ex.Name, step.name)
	}
	return fmt.Errorf("still unhealthy after recovery")
}
