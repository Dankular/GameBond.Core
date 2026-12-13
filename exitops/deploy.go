package exitops

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"
)

// Node describes one exit for a deploy.
type Node struct {
	Name      string
	Project   string
	Workdir   string
	Service   string
	Container string
	// ComposeFiles are used when no live container exists to copy the set from.
	ComposeFiles []string
	// GuardedConfigs are config files (relative to Workdir) that must keep their L2 "bridge" block through a deploy.
	GuardedConfigs []string
	// WatchdogUnits rewrite the exit's config when it looks unhealthy and are paused for the deploy
	// (default gamebond-controlplane, gb-role-arbiter).
	WatchdogUnits []string
}

// ManagedFile is a file a deploy owns on the host: it is written before the container is recreated and put back
// (or removed, when it did not exist) if the deploy rolls back.
type ManagedFile struct {
	Path string // absolute path on the host
	Data []byte
	Mode string // octal, default 644
	// After runs once the file was changed, and again after it is restored on rollback (for example restarting
	// the firewall unit that reads it).
	After string
}

// Options tunes one deploy.
type Options struct {
	Image string
	// Files are written (only when their content differs) before the image is switched.
	Files []ManagedFile
	// PullAuth is a docker config.json used only to pull Image when the host does not have it.
	PullAuth []byte
	DryRun   bool
	// HealthWait is how long the recreated container has to turn healthy (default 60 s).
	HealthWait time.Duration
	// AfterRecreate runs after the container was recreated, including after a rollback. The exit host's reverse
	// forward rules point at the container's address, which a recreate can change.
	AfterRecreate func(ctx context.Context) error
	Logf          func(format string, args ...any)
	// Sleep is replaceable for tests.
	Sleep func(time.Duration)
}

// Result summarises a deploy.
type Result struct {
	Node       string
	Image      string
	Health     string
	RolledBack bool
	Restored   []string // guarded configs whose bridge block had to be put back
	Paused     []string // watchdogs that were paused (and resumed)
	Plan       []string // what a dry run would do
}

// Deployer deploys images to exits.
type Deployer struct{ Host Host }

func (o *Options) logf(f string, a ...any) {
	if o.Logf != nil {
		o.Logf(f, a...)
	}
}

func (o *Options) sleep(d time.Duration) {
	if o.Sleep != nil {
		o.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (d *Deployer) sh(ctx context.Context, cmd string, stdin []byte, timeout time.Duration) ([]byte, error) {
	return d.Host.Run(ctx, cmd, stdin, timeout)
}

// liveComposeFiles are the compose files the running container was created with. Deploy and rollback must use the
// same set: leaving out an overlay the exit was started with crash-loops it (2026-12-05, ionos).
func (d *Deployer) liveComposeFiles(ctx context.Context, n Node) []string {
	out, err := d.sh(ctx, fmt.Sprintf(`docker inspect %s --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}'`, shq(n.Container)), nil, 20*time.Second)
	if err != nil {
		return nil
	}
	var files []string
	for _, p := range strings.Split(strings.TrimSpace(string(out)), ",") {
		if p == "" {
			continue
		}
		if _, err := d.sh(ctx, "test -e "+shq(p), nil, 10*time.Second); err == nil {
			files = append(files, p)
		}
	}
	return files
}

func (d *Deployer) composeCmd(n Node, files []string) string {
	if len(files) == 0 {
		for _, f := range n.ComposeFiles {
			files = append(files, n.Workdir+"/"+f)
		}
	}
	var fs []string
	for _, f := range files {
		fs = append(fs, "-f "+shq(f))
	}
	return fmt.Sprintf("cd %s && docker compose --project-name %s --env-file %s %s up -d --no-deps --force-recreate %s",
		shq(n.Workdir), shq(n.Project), shq(n.Workdir+"/deploy.env"), strings.Join(fs, " "), shq(n.Service))
}

func (d *Deployer) health(ctx context.Context, n Node) string {
	out, err := d.sh(ctx, fmt.Sprintf("docker inspect %s --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}'", shq(n.Container)), nil, 15*time.Second)
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return "missing"
	}
	return strings.TrimSpace(string(out))
}

func (d *Deployer) waitHealthy(ctx context.Context, n Node, o *Options, wait time.Duration) string {
	state := "unknown"
	for waited := time.Duration(0); waited <= wait; waited += 2 * time.Second {
		o.sleep(2 * time.Second)
		if state = d.health(ctx, n); state == "healthy" {
			return state
		}
		if ctx.Err() != nil {
			break
		}
	}
	return state
}

func (d *Deployer) put(ctx context.Context, path string, data []byte) error {
	t := shq(path)
	tmp := shq(path + ".gbtmp")
	_, err := d.sh(ctx, fmt.Sprintf("cat > %[1]s && (chmod --reference=%[2]s %[1]s 2>/dev/null; true) && mv %[1]s %[2]s", tmp, t), data, 30*time.Second)
	return err
}

// SetEnvImage returns env with the GAMEBOND_IMAGE line set to image (appended if there is none).
func SetEnvImage(env []byte, image string) []byte {
	lines := strings.Split(strings.TrimRight(string(env), "\n"), "\n")
	set := false
	for i, l := range lines {
		if strings.HasPrefix(l, "GAMEBOND_IMAGE=") {
			lines[i], set = "GAMEBOND_IMAGE="+image, true
		}
	}
	if !set {
		lines = append(lines, "GAMEBOND_IMAGE="+image)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

type savedFile struct {
	f       ManagedFile
	existed bool
	old     []byte
	changed bool
}

// writeFile writes data to path atomically, creating the directory, with the given octal mode.
func (d *Deployer) writeFile(ctx context.Context, path string, data []byte, mode string) error {
	if mode == "" {
		mode = "644"
	}
	t, tmp := shq(path), shq(path+".gbtmp")
	cmd := fmt.Sprintf("mkdir -p %s && umask 077 && cat > %s && chmod %s %s && mv %s %s", shq(dirOf(path)), tmp, mode, tmp, tmp, t)
	_, err := d.sh(ctx, cmd, data, 30*time.Second)
	return err
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

// pullImage makes the image present on the host, logging in only for this pull.
func (d *Deployer) pullImage(ctx context.Context, image string, auth []byte) error {
	if len(auth) == 0 {
		return nil // compose pulls it as part of the recreate
	}
	if _, err := d.sh(ctx, "docker image inspect "+shq(image)+" >/dev/null 2>&1", nil, 20*time.Second); err == nil {
		return nil
	}
	cmd := "set -e; D=$(mktemp -d); trap 'rm -rf \"$D\"' EXIT; cat > \"$D/config.json\"; DOCKER_CONFIG=\"$D\" docker pull " + shq(image)
	_, err := d.sh(ctx, cmd, auth, 600*time.Second)
	return err
}

type savedConfig struct {
	rel       string
	data      []byte
	hadBridge bool
}

// Deploy rolls image out to n with the safety steps that every past outage called for.
func (d *Deployer) Deploy(ctx context.Context, n Node, o Options) (res Result, err error) {
	res = Result{Node: n.Name, Image: o.Image}
	if o.HealthWait == 0 {
		o.HealthWait = 60 * time.Second
	}
	units := n.WatchdogUnits
	if len(units) == 0 {
		units = []string{"gamebond-controlplane", "gb-role-arbiter"}
	}
	files := d.liveComposeFiles(ctx, n)
	compose := d.composeCmd(n, files)
	envPath := n.Workdir + "/deploy.env"
	oldEnv, err := d.sh(ctx, "cat "+shq(envPath), nil, 15*time.Second)
	if err != nil {
		return res, fmt.Errorf("%s: read deploy.env: %w", n.Name, err)
	}
	var saved []savedConfig
	for _, rel := range n.GuardedConfigs {
		data, rerr := d.sh(ctx, "cat "+shq(n.Workdir+"/"+rel), nil, 15*time.Second)
		if rerr == nil {
			saved = append(saved, savedConfig{rel: rel, data: data, hadBridge: bytes.Contains(data, []byte(`"bridge"`))})
		}
	}
	if o.DryRun {
		res.Plan = append(res.Plan, "compose: "+compose, fmt.Sprintf("live compose files: %v", files))
		for _, u := range units {
			if _, aerr := d.sh(ctx, "systemctl is-active --quiet "+shq(u), nil, 15*time.Second); aerr == nil {
				res.Plan = append(res.Plan, "would pause watchdog: "+u)
			}
		}
		for _, s := range saved {
			state := "absent"
			if s.hadBridge {
				state = "present"
			}
			res.Plan = append(res.Plan, fmt.Sprintf("guarded config %s: bridge block %s", s.rel, state))
		}
		for _, f := range o.Files {
			cur, rerr := d.sh(ctx, "cat "+shq(f.Path), nil, 15*time.Second)
			switch {
			case rerr != nil:
				res.Plan = append(res.Plan, "file "+f.Path+": would be created")
			case !bytes.Equal(cur, f.Data):
				res.Plan = append(res.Plan, "file "+f.Path+": would change")
			default:
				res.Plan = append(res.Plan, "file "+f.Path+": unchanged")
			}
		}
		if _, ierr := d.sh(ctx, "docker image inspect "+shq(o.Image)+" >/dev/null 2>&1", nil, 20*time.Second); ierr != nil {
			res.Plan = append(res.Plan, "image "+o.Image+": would be pulled")
		}
		res.Health = "dry-run"
		return res, nil
	}

	// A deploy restarts the exit, which a watchdog reads as "the exit died": on 2026-12-05 the control plane promoted
	// and wrote the passthrough config over the primary's, crash-looping it. Pause them, and always resume them.
	for _, u := range units {
		if _, aerr := d.sh(ctx, "systemctl is-active --quiet "+shq(u), nil, 15*time.Second); aerr == nil {
			if _, serr := d.sh(ctx, "systemctl stop "+shq(u), nil, 30*time.Second); serr != nil {
				return res, fmt.Errorf("%s: pause %s: %w", n.Name, u, serr)
			}
			res.Paused = append(res.Paused, u)
			o.logf("WATCHDOG_PAUSED: %s", u)
		}
	}
	defer func() {
		for _, u := range res.Paused {
			if _, serr := d.sh(context.Background(), "systemctl start "+shq(u), nil, 30*time.Second); serr == nil {
				o.logf("WATCHDOG_RESUMED: %s", u)
			} else {
				o.logf("could not resume %s: %v", u, serr)
			}
		}
	}()

	var savedFiles []savedFile
	rollback := func(cause error) (Result, error) {
		o.logf("DEPLOY_ERROR: %v; rolling back", cause)
		res.RolledBack = true
		if perr := d.put(context.Background(), envPath, oldEnv); perr != nil {
			return res, fmt.Errorf("%s: %v; rollback could not restore deploy.env: %w", n.Name, cause, perr)
		}
		for _, s := range saved {
			if perr := d.put(context.Background(), n.Workdir+"/"+s.rel, s.data); perr != nil {
				o.logf("rollback: could not restore %s: %v", s.rel, perr)
			}
		}
		for _, sf := range savedFiles {
			if !sf.changed {
				continue
			}
			var perr error
			if sf.existed {
				perr = d.writeFile(context.Background(), sf.f.Path, sf.old, sf.f.Mode)
			} else {
				_, perr = d.sh(context.Background(), "rm -f "+shq(sf.f.Path), nil, 15*time.Second)
			}
			if perr != nil {
				o.logf("rollback: could not restore %s: %v", sf.f.Path, perr)
			}
			if sf.f.After != "" {
				_, _ = d.sh(context.Background(), sf.f.After, nil, 60*time.Second)
			}
		}
		_, _ = d.sh(context.Background(), compose, nil, 180*time.Second)
		res.Health = d.waitHealthy(context.Background(), n, &o, 60*time.Second)
		o.logf("ROLLBACK_HEALTH: %s", res.Health)
		d.afterRecreate(context.Background(), &o)
		return res, fmt.Errorf("%s: deploy of %s failed (%v); rolled back, health %s", n.Name, o.Image, cause, res.Health)
	}

	if perr := d.pullImage(ctx, o.Image, o.PullAuth); perr != nil {
		return rollback(perr)
	}
	for _, f := range o.Files {
		sf := savedFile{f: f}
		cur, rerr := d.sh(ctx, "cat "+shq(f.Path), nil, 15*time.Second)
		sf.existed, sf.old = rerr == nil, cur
		if sf.existed && bytes.Equal(cur, f.Data) {
			savedFiles = append(savedFiles, sf)
			continue
		}
		sf.changed = true
		savedFiles = append(savedFiles, sf)
		if werr := d.writeFile(ctx, f.Path, f.Data, f.Mode); werr != nil {
			return rollback(werr)
		}
		o.logf("FILE_WRITTEN: %s", f.Path)
		if f.After != "" {
			if _, aerr := d.sh(ctx, f.After, nil, 60*time.Second); aerr != nil {
				return rollback(fmt.Errorf("%s after-write command: %w", f.Path, aerr))
			}
		}
	}
	if perr := d.put(ctx, envPath, SetEnvImage(oldEnv, o.Image)); perr != nil {
		return rollback(perr)
	}
	if _, cerr := d.sh(ctx, compose, nil, 180*time.Second); cerr != nil {
		return rollback(cerr)
	}
	res.Health = d.waitHealthy(ctx, n, &o, o.HealthWait)
	if res.Health != "healthy" {
		return rollback(fmt.Errorf("container is %s after %s", res.Health, o.HealthWait))
	}

	// A deploy can rewrite a config without its bridge block; the exit then cannot be a primary. Put it back.
	restored := false
	for _, s := range saved {
		cur, rerr := d.sh(ctx, "cat "+shq(n.Workdir+"/"+s.rel), nil, 15*time.Second)
		if rerr == nil && s.hadBridge && !bytes.Contains(cur, []byte(`"bridge"`)) {
			if perr := d.put(ctx, n.Workdir+"/"+s.rel, s.data); perr != nil {
				return rollback(perr)
			}
			res.Restored = append(res.Restored, s.rel)
			o.logf("RESTORED_CONFIG: %s (deploy dropped the bridge block)", s.rel)
			restored = true
		}
	}
	if restored {
		if _, cerr := d.sh(ctx, compose, nil, 180*time.Second); cerr != nil {
			return rollback(cerr)
		}
		if res.Health = d.waitHealthy(ctx, n, &o, o.HealthWait); res.Health != "healthy" {
			return rollback(fmt.Errorf("container is %s after restoring the bridge block", res.Health))
		}
	}
	d.afterRecreate(ctx, &o)
	return res, nil
}

func (d *Deployer) afterRecreate(ctx context.Context, o *Options) {
	if o.AfterRecreate == nil {
		return
	}
	if err := o.AfterRecreate(ctx); err != nil {
		o.logf("after-recreate hook failed: %v", err)
	}
}

// RecoveryLock is the deploy lock on the recovery watchdog's host (lock-all under its state dir, the unix time it
// was taken). The watchdog ignores an expired lock, so a deploy that dies cannot disable repair forever.
type RecoveryLock struct {
	Host Host
	Dir  string // default /var/lib/gb-recovery
}

// Take returns release. It reports (nil, nil) when the watchdog is not installed there, so a deploy can go ahead
// without it.
func (l RecoveryLock) Take(ctx context.Context) (release func(), err error) {
	dir := l.Dir
	if dir == "" {
		dir = "/var/lib/gb-recovery"
	}
	out, err := l.Host.Run(ctx, fmt.Sprintf("if [ -d %[1]s ]; then date +%%s > %[1]s/lock-all && echo locked; fi", shq(dir)), nil, 20*time.Second)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(out), "locked") {
		return nil, nil
	}
	return func() { _, _ = l.Host.Run(context.Background(), "rm -f "+shq(dir+"/lock-all"), nil, 20*time.Second) }, nil
}
