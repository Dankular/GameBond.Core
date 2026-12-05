package exitops

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Role is an exit's provisioning mode.
type Role string

const (
	Primary     Role = "primary"
	Passthrough Role = "passthrough"
)

// RoleAction is what the arbiter should do after a probe.
type RoleAction int

const (
	RoleNone RoleAction = iota
	Promote             // standby takes over because the preferred primary is gone
	Demote              // standby hands back because the preferred primary serves again
)

// RolePolicy holds the arbiter's thresholds, in consecutive one-second probes.
type RolePolicy struct{ DownSecs, UpSecs int }

func (p RolePolicy) withDefaults() RolePolicy {
	if p.DownSecs <= 0 {
		p.DownSecs = 12
	}
	if p.UpSecs <= 0 {
		p.UpSecs = 10
	}
	return p
}

// DecideRole is gb-role-arbiter.sh's loop body: a passthrough standby promotes after DownSecs consecutive failed
// probes of the preferred primary's broker; a primary standby demotes after UpSecs consecutive good ones (and the
// broker still answering), so there is never a second DHCP authority once the preferred primary is back.
func DecideRole(mode Role, down, up int, brokerOK bool, p RolePolicy) RoleAction {
	p = p.withDefaults()
	switch mode {
	case Passthrough:
		if down >= p.DownSecs {
			return Promote
		}
	case Primary:
		if up >= p.UpSecs && brokerOK {
			return Demote
		}
	}
	return RoleNone
}

// ModeOf reads provisioning.mode from a config document.
func ModeOf(data []byte) (Role, error) {
	var d struct {
		Provisioning struct {
			Mode string `json:"mode"`
		} `json:"provisioning"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return "", err
	}
	return Role(d.Provisioning.Mode), nil
}

// Arbiter switches one standby exit between its primary and passthrough configs.
type Arbiter struct {
	Host        Host
	Container   string
	Config      string // live config file the container mounts
	PrimaryCfg  string
	Passthrough string
	PeerBroker  string // host:port of the preferred primary's segment broker on the backbone
	HealthyWait time.Duration
	DryRun      bool
	Logf        func(format string, args ...any)
	Sleep       func(time.Duration)
	Now         func() time.Time
	down, up    int
}

func (a *Arbiter) logf(f string, v ...any) {
	if a.Logf != nil {
		a.Logf(f, v...)
	}
}

func (a *Arbiter) sleep(d time.Duration) {
	if a.Sleep != nil {
		a.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (a *Arbiter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Arbiter) mode(ctx context.Context, path string) (Role, error) {
	out, err := a.Host.Run(ctx, "cat "+shq(path), nil, 10*time.Second)
	if err != nil {
		return "", err
	}
	return ModeOf(out)
}

// BrokerOK probes the preferred primary's segment broker from inside the container's network namespace, where the
// backbone lives. The broker only listens while that exit is a healthy primary, so a live host with a dead exit
// container still counts as down.
func (a *Arbiter) BrokerOK(ctx context.Context) bool {
	i := strings.LastIndex(a.PeerBroker, ":")
	if i < 0 {
		return false
	}
	host, port := a.PeerBroker[:i], a.PeerBroker[i+1:]
	cmd := fmt.Sprintf(`pid=$(docker inspect -f '{{.State.Pid}}' %s 2>/dev/null); [ -n "$pid" ] && [ "$pid" != 0 ] && nsenter -t "$pid" -n timeout 2 bash -c %s`,
		shq(a.Container), shq("exec 3<>/dev/tcp/"+host+"/"+port))
	_, err := a.Host.Run(ctx, cmd, nil, 6*time.Second)
	return err == nil
}

func (a *Arbiter) healthy(ctx context.Context) bool {
	out, err := a.Host.Run(ctx, fmt.Sprintf("docker inspect %s --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.State.Status}}'", shq(a.Container)), nil, 10*time.Second)
	return err == nil && strings.TrimSpace(string(out)) == "healthy|running"
}

// SwitchTo installs the config for want, signals the exit to reload, and rolls back if it is not healthy in time.
func (a *Arbiter) SwitchTo(ctx context.Context, want Role) error {
	src := a.PrimaryCfg
	if want == Passthrough {
		src = a.Passthrough
	}
	if m, err := a.mode(ctx, src); err != nil || m != want {
		return fmt.Errorf("refusing: %s is not a %s config (mode %q, err %v)", src, want, m, err)
	}
	if a.DryRun {
		a.logf("DRY RUN: would switch to %s using %s", want, src)
		return nil
	}
	wait := a.HealthyWait
	if wait == 0 {
		wait = 60 * time.Second
	}
	prev, err := a.Host.Run(ctx, "cat "+shq(a.Config), nil, 10*time.Second)
	if err != nil {
		return err
	}
	backup := fmt.Sprintf("%s.arbiter-prev-%d", a.Config, a.now().Unix())
	if _, err := a.Host.Run(ctx, fmt.Sprintf("cp -p %s %s && cp %s %s", shq(a.Config), shq(backup), shq(src), shq(a.Config)), nil, 15*time.Second); err != nil {
		return fmt.Errorf("could not install %s: %w", src, err)
	}
	rollback := func() {
		_, _ = a.Host.Run(context.Background(), fmt.Sprintf("cp -p %s %s", shq(backup), shq(a.Config)), nil, 15*time.Second)
		_ = prev
		if _, err := a.Host.Run(context.Background(), "docker kill -s HUP "+shq(a.Container), nil, 15*time.Second); err != nil {
			_, _ = a.Host.Run(context.Background(), "docker restart "+shq(a.Container), nil, 60*time.Second)
		}
	}
	a.logf("switching to %s (previous config saved at %s); SIGHUP %s", want, backup, a.Container)
	if _, err := a.Host.Run(ctx, "docker kill -s HUP "+shq(a.Container), nil, 15*time.Second); err != nil {
		_, _ = a.Host.Run(ctx, fmt.Sprintf("cp -p %s %s", shq(backup), shq(a.Config)), nil, 15*time.Second)
		return fmt.Errorf("SIGHUP failed: %w", err)
	}
	a.sleep(3 * time.Second)
	for waited := time.Duration(0); waited < wait; waited += 3 * time.Second {
		if a.healthy(ctx) {
			a.logf("now %s and healthy", want)
			return nil
		}
		a.sleep(3 * time.Second)
	}
	a.logf("NOT healthy %s after switching to %s; rolling back", wait, want)
	rollback()
	return fmt.Errorf("not healthy after switching to %s; rolled back", want)
}

// Tick runs one probe-and-decide pass; call it once a second. It satisfies controlplane.Healer.
func (a *Arbiter) Tick(time.Time) string {
	ctx := context.Background()
	mode, err := a.mode(ctx, a.Config)
	if err != nil {
		return "role: cannot read config: " + err.Error()
	}
	ok := a.BrokerOK(ctx)
	if ok {
		a.up, a.down = a.up+1, 0
	} else {
		a.down, a.up = a.down+1, 0
	}
	switch DecideRole(mode, a.down, a.up, ok && a.BrokerOK(ctx), RolePolicy{}) {
	case Promote:
		a.down = 0
		if err := a.SwitchTo(ctx, Primary); err != nil {
			return "role: promote failed: " + err.Error()
		}
		return "role: preferred primary unreachable; promoted to primary"
	case Demote:
		a.up = 0
		if err := a.SwitchTo(ctx, Passthrough); err != nil {
			return "role: demote failed: " + err.Error()
		}
		return "role: preferred primary serving again; demoted to passthrough"
	}
	return ""
}
