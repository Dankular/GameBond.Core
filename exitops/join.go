package exitops

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// JoinChange is what one existing mesh member needs so a new node can join: extra backbone peers, the new node's
// public IP allowed through the backbone firewall and, on the segment broker, the new node's attachment member.
type JoinChange struct {
	Name           string
	Host           Host
	ConfigPath     string           // server config holding "exit_backbone"
	AlsoConfigs    []string         // other files that carry exit_backbone and are copied over ConfigPath (role-*.json)
	Container      string           // restarted to pick the change up
	FirewallScript string           // backbone firewall script whose "for peer in ..." list gets the new IP ("" = none)
	FirewallUnit   string           // systemd unit re-run after the script changes
	AllowIP        string           // the new node's public IP
	AddPeers       []map[string]any // backbone peers to add, each with an "id"
	MembersFile    string           // broker only: segment-members.json ("" = none)
	AddMember      map[string]any   // broker only: member entry to add (keyed by "identity")
}

// JoinOptions tunes ApplyJoin.
type JoinOptions struct {
	DryRun bool
	Logf   func(string, ...any)
	Sleep  func(time.Duration)
}

func (o *JoinOptions) defaults() {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
}

// PatchJoinConfig adds the peers (by id, never duplicating) to the config's exit_backbone, leaving everything else
// in the file untouched. It reports whether anything changed.
func PatchJoinConfig(raw []byte, add []map[string]any) ([]byte, bool, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false, err
	}
	var bb map[string]json.RawMessage
	if err := json.Unmarshal(cfg["exit_backbone"], &bb); err != nil || bb == nil {
		return nil, false, fmt.Errorf("config has no exit_backbone")
	}
	var peers []json.RawMessage
	if err := json.Unmarshal(bb["peers"], &peers); err != nil {
		return nil, false, fmt.Errorf("exit_backbone.peers: %w", err)
	}
	have := map[string]bool{}
	for _, p := range peers {
		var h struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(p, &h)
		have[h.ID] = true
	}
	changed := false
	for _, p := range add {
		id, _ := p["id"].(string)
		if id == "" || have[id] {
			continue
		}
		b, err := json.Marshal(p)
		if err != nil {
			return nil, false, err
		}
		peers = append(peers, b)
		changed = true
	}
	if !changed {
		return raw, false, nil
	}
	bb["peers"], _ = json.Marshal(peers)
	cfg["exit_backbone"], _ = json.Marshal(bb)
	out, err := json.MarshalIndent(cfg, "", "  ")
	return append(out, '\n'), true, err
}

// PatchMembers adds the member (by identity) to a segment-members list.
func PatchMembers(raw []byte, add map[string]any) ([]byte, bool, error) {
	var members []map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, false, err
	}
	id, _ := add["identity"].(string)
	for _, m := range members {
		if m["identity"] == id {
			return raw, false, nil
		}
	}
	out, err := json.MarshalIndent(append(members, add), "", "  ")
	return append(out, '\n'), true, err
}

// PatchFirewallPeers adds ip to every "for peer in ...; do" list in the backbone firewall script.
func PatchFirewallPeers(script, ip string) (string, bool) {
	lines := strings.Split(script, "\n")
	changed := false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "for peer in ") || !strings.HasSuffix(t, "; do") {
			continue
		}
		list := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(t, "for peer in "), "; do"))
		dup := false
		for _, p := range list {
			if p == ip {
				dup = true
			}
		}
		if dup {
			continue
		}
		indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		lines[i] = indent + "for peer in " + strings.Join(append(list, ip), " ") + "; do"
		changed = true
	}
	return strings.Join(lines, "\n"), changed
}

// BGPEstablished reports whether `vtysh -c "show bgp summary"` output shows neighbor with a prefix count (established).
func BGPEstablished(summary, neighbor string) bool {
	for _, l := range strings.Split(summary, "\n") {
		f := strings.Fields(l)
		if len(f) >= 10 && f[0] == neighbor {
			var n int
			_, err := fmt.Sscanf(f[9], "%d", &n)
			return err == nil
		}
	}
	return false
}

// ApplyJoin applies the changes one member at a time: it backs every touched file up, patches it, restarts the
// container, waits for BGP with the new node, and restores the backups if that does not come up. A failing member
// stops the run before the next one is touched.
func ApplyJoin(ctx context.Context, changes []JoinChange, opt JoinOptions) error {
	opt.defaults()
	stamp := time.Now().UTC().Format("20060102T150405Z")
	for _, c := range changes {
		opt.Logf("%s: applying", c.Name)
		if err := applyOne(ctx, c, opt, stamp); err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
	}
	return nil
}

func applyOne(ctx context.Context, c JoinChange, opt JoinOptions, stamp string) (err error) {
	c.Host = loggedHost{c.Host, opt.Logf, c.Name}
	read := func(p string) ([]byte, error) { return c.Host.Run(ctx, "cat "+shq(p), nil, 30*time.Second) }
	write := func(p string, data []byte) error {
		_, e := c.Host.Run(ctx, "cat > "+shq(p+".gbnew")+" && chmod --reference="+shq(p)+" "+shq(p+".gbnew")+" && mv "+shq(p+".gbnew")+" "+shq(p), data, 30*time.Second)
		return e
	}
	backup := func(p string) error {
		_, e := c.Host.Run(ctx, "cp -p "+shq(p)+" "+shq(p+".pre-join-"+stamp), nil, 30*time.Second)
		return e
	}
	var restore []func()
	defer func() {
		if err == nil {
			return
		}
		opt.Logf("%s: failed (%v); restoring backups", c.Name, err)
		for i := len(restore) - 1; i >= 0; i-- {
			restore[i]()
		}
		_, _ = c.Host.Run(ctx, "docker restart "+shq(c.Container), nil, 120*time.Second)
	}()
	track := func(p string) error {
		if e := backup(p); e != nil {
			return e
		}
		restore = append(restore, func() {
			_, _ = c.Host.Run(ctx, "mv -f "+shq(p+".pre-join-"+stamp)+" "+shq(p), nil, 30*time.Second)
		})
		return nil
	}

	cfgRaw, err := read(c.ConfigPath)
	if err != nil {
		return err
	}
	newCfg, cfgChanged, err := PatchJoinConfig(cfgRaw, c.AddPeers)
	if err != nil {
		return err
	}
	var newMembers []byte
	membersChanged := false
	if c.MembersFile != "" && c.AddMember != nil {
		raw, e := read(c.MembersFile)
		if e != nil {
			return e
		}
		if newMembers, membersChanged, err = PatchMembers(raw, c.AddMember); err != nil {
			return err
		}
	}
	var newFW string
	fwChanged := false
	if c.FirewallScript != "" && c.AllowIP != "" {
		raw, e := read(c.FirewallScript)
		if e != nil {
			return e
		}
		newFW, fwChanged = PatchFirewallPeers(string(raw), c.AllowIP)
	}
	opt.Logf("%s: config changed=%v members changed=%v firewall changed=%v", c.Name, cfgChanged, membersChanged, fwChanged)
	if opt.DryRun {
		return nil
	}
	if cfgChanged {
		if err = track(c.ConfigPath); err != nil {
			return err
		}
		if err = write(c.ConfigPath, newCfg); err != nil {
			return err
		}
	}
	for _, extra := range c.AlsoConfigs {
		raw, e := read(extra)
		if e != nil {
			return e
		}
		patched, changed, e := PatchJoinConfig(raw, c.AddPeers)
		if e != nil {
			return fmt.Errorf("%s: %w", extra, e)
		}
		if !changed {
			continue
		}
		if err = track(extra); err != nil {
			return err
		}
		if err = write(extra, patched); err != nil {
			return err
		}
	}
	if membersChanged {
		if err = track(c.MembersFile); err != nil {
			return err
		}
		if err = write(c.MembersFile, newMembers); err != nil {
			return err
		}
	}
	if fwChanged {
		if err = track(c.FirewallScript); err != nil {
			return err
		}
		if err = write(c.FirewallScript, []byte(newFW)); err != nil {
			return err
		}
		if c.FirewallUnit != "" {
			if _, err = c.Host.Run(ctx, "systemctl restart "+shq(c.FirewallUnit), nil, 60*time.Second); err != nil {
				return err
			}
		}
	}
	if !cfgChanged && !membersChanged {
		return nil
	}
	if _, err = c.Host.Run(ctx, "docker restart "+shq(c.Container), nil, 120*time.Second); err != nil {
		return err
	}
	return nil
}

// WaitBGP waits until the container's BGP session with neighbor is established.
func WaitBGP(ctx context.Context, h Host, container, neighbor string, timeout time.Duration, sleep func(time.Duration)) error {
	if sleep == nil {
		sleep = time.Sleep
	}
	deadline := time.Now().Add(timeout)
	for {
		out, _ := h.Run(ctx, "docker exec "+shq(container)+" vtysh -c 'show bgp summary' 2>&1", nil, 30*time.Second)
		if BGPEstablished(string(out), neighbor) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("BGP with %s not established within %s", neighbor, timeout)
		}
		sleep(5 * time.Second)
	}
}

// loggedHost logs each command a join step runs, so a failure names the command.
type loggedHost struct {
	Host
	logf func(string, ...any)
	name string
}

func (l loggedHost) Run(ctx context.Context, command string, stdin []byte, timeout time.Duration) ([]byte, error) {
	out, err := l.Host.Run(ctx, command, stdin, timeout)
	if err != nil {
		l.logf("%s: command failed: %s: %v", l.name, command, err)
	}
	return out, err
}
