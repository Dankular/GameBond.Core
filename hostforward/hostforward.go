// Package hostforward keeps an exit host's reverse-proxy rules correct: every public TCP/UDP port the host does
// not use itself is forwarded into the exit container, which hands it on to the tunnel client.
//
// This is the logic of tools/host-forward.sh as a reconciler. The script only ran when someone remembered to
// run it, and a recreated container (new bridge address, new published ports) silently left the rules pointing at
// a dead address, so every forwarded port black-holed. Reconcile compares the live rules with what the host and
// container look like now, and repairs any difference.
package hostforward

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Table is the nftables table that holds the rules; deleting it restores the host exactly.
	Table = "gamebond_exit"
	// Tag marks the DOCKER-USER accept rule this package owns.
	Tag = "gamebond-reverse-forward"
)

// Runner runs a host command. It is an interface so the reconciler can be tested without a host.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Desired is what the rules should be, derived from the host and the container as they are right now.
type Desired struct {
	WAN         string
	PublicAddrs []string // sorted
	ContainerIP string
	TCPExclude  []int // sorted, unique
	UDPExclude  []int
}

// Reconciler repairs the reverse-forward rules for one exit container.
type Reconciler struct {
	Container string
	// ExtraExcludeTCP and ExtraExcludeUDP are ports to leave on the host in addition to the ones it listens on.
	ExtraExcludeTCP, ExtraExcludeUDP []int
	Run                              Runner
	// Timeout bounds one pass (default 30 s).
	Timeout time.Duration
	// Every is the minimum gap between passes when driven by Tick (default 10 s).
	Every time.Duration
	// DryRun makes Tick only report what it would repair.
	DryRun bool

	last time.Time
}

// Discover reads the host and container state the rules depend on.
func (r *Reconciler) Discover(ctx context.Context) (Desired, error) {
	var d Desired
	route, err := r.Run.Run(ctx, "", "ip", "-4", "route", "show", "default")
	if err != nil {
		return d, err
	}
	if d.WAN = parseDefaultDev(route); d.WAN == "" {
		return d, fmt.Errorf("no default route")
	}
	addrs, err := r.Run.Run(ctx, "", "ip", "-4", "-o", "addr", "show", "dev", d.WAN)
	if err != nil {
		return d, err
	}
	if d.PublicAddrs = parseAddrs(addrs); len(d.PublicAddrs) == 0 {
		return d, fmt.Errorf("no IPv4 address on %s", d.WAN)
	}
	ip, err := r.Run.Run(ctx, "", "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", r.Container)
	if err != nil {
		return d, err
	}
	if d.ContainerIP = firstAddr(ip); d.ContainerIP == "" {
		return d, fmt.Errorf("container %s has no address (not running?)", r.Container)
	}
	tcp, err := r.Run.Run(ctx, "", "ss", "-ltnH")
	if err != nil {
		return d, err
	}
	udp, err := r.Run.Run(ctx, "", "ss", "-lunH")
	if err != nil {
		return d, err
	}
	// A failed docker ps leaves Docker's published ports out of the exclusions, which would forward them away
	// from their owners. Treat it as a failed pass instead.
	published, err := r.Run.Run(ctx, "", "docker", "ps", "--format", "{{.Ports}}")
	if err != nil {
		return d, err
	}
	d.TCPExclude = unionPorts([]int{22}, parseListening(tcp), parseDockerPorts(published, "tcp"), r.ExtraExcludeTCP)
	d.UDPExclude = unionPorts(parseListening(udp), parseDockerPorts(published, "udp"), r.ExtraExcludeUDP)
	return d, nil
}

// Script is the nft transaction that installs the rules. The delete sits inside the same transaction as the
// re-add, so the host is never without them (a separate delete then add leaves a gap, and a failure between the
// two leaves the host with no forwarding at all).
func (d Desired) Script() string {
	pub := strings.Join(d.PublicAddrs, ", ")
	return fmt.Sprintf(`add table ip %[1]s
delete table ip %[1]s
add table ip %[1]s
add chain ip %[1]s pre { type nat hook prerouting priority dstnat - 10; policy accept; }
add rule ip %[1]s pre iifname "%[2]s" ip daddr { %[3]s } tcp dport != { %[4]s } dnat to %[6]s
add rule ip %[1]s pre iifname "%[2]s" ip daddr { %[3]s } udp dport != { %[5]s } dnat to %[6]s
`, Table, d.WAN, pub, portSet(d.TCPExclude), portSet(d.UDPExclude), d.ContainerIP)
}

func portSet(p []int) string {
	if len(p) == 0 {
		return "0"
	}
	s := make([]string, len(p))
	for i, v := range p {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ", ")
}

// Live is the part of the installed table that Reconcile compares.
type Live struct {
	WAN              string
	PublicAddrs      []string
	TCPExclude       []int
	UDPExclude       []int
	TCPTo, UDPTo     string
	haveTCP, haveUDP bool
}

var (
	reRule  = regexp.MustCompile(`iifname "([^"]+)" ip daddr (\{[^}]*\}|\S+) (tcp|udp) dport != (\{[^}]*\}|\S+) dnat to (\S+)`)
	reSplit = regexp.MustCompile(`[,\s{}]+`)
)

// ParseLive reads `nft list table ip gamebond_exit` output.
func ParseLive(text string) Live {
	var l Live
	for _, m := range reRule.FindAllStringSubmatch(text, -1) {
		l.WAN = m[1]
		l.PublicAddrs = sortedStrings(splitSet(m[2]))
		ports := expandPorts(splitSet(m[4]))
		if m[3] == "tcp" {
			l.TCPExclude, l.TCPTo, l.haveTCP = ports, m[5], true
		} else {
			l.UDPExclude, l.UDPTo, l.haveUDP = ports, m[5], true
		}
	}
	return l
}

func splitSet(s string) []string {
	var out []string
	for _, f := range reSplit.Split(s, -1) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func expandPorts(items []string) []int {
	var out []int
	for _, it := range items {
		if lo, hi, ok := strings.Cut(it, "-"); ok {
			a, e1 := strconv.Atoi(lo)
			b, e2 := strconv.Atoi(hi)
			for p := a; e1 == nil && e2 == nil && p <= b && p-a < 65536; p++ {
				out = append(out, p)
			}
			continue
		}
		if p, err := strconv.Atoi(it); err == nil {
			out = append(out, p)
		}
	}
	return unionPorts(out)
}

// Matches reports whether the installed rules are exactly what d asks for.
func (l Live) Matches(d Desired) bool {
	return l.haveTCP && l.haveUDP && l.WAN == d.WAN && l.TCPTo == d.ContainerIP && l.UDPTo == d.ContainerIP &&
		equalStrings(l.PublicAddrs, d.PublicAddrs) && equalInts(l.TCPExclude, d.TCPExclude) && equalInts(l.UDPExclude, d.UDPExclude)
}

// Result says what one pass did.
type Result struct {
	Changed bool
	Detail  string
	Flushed int // stale conntrack entries removed
}

// Reconcile makes the host match Desired and reports whether it had to change anything. With dryRun it only reports.
func (r *Reconciler) Reconcile(ctx context.Context, dryRun bool) (Result, error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	d, err := r.Discover(ctx)
	if err != nil {
		return Result{}, err
	}
	var problems []string
	live, _ := r.Run.Run(ctx, "", "nft", "list", "table", "ip", Table) // a missing table is simply "not installed"
	if !ParseLive(live).Matches(d) {
		problems = append(problems, "nft rules differ from the container address/ports")
	}
	userOK, stale, err := r.dockerUserState(ctx, d.ContainerIP)
	if err != nil {
		return Result{}, err
	}
	if !userOK {
		problems = append(problems, "DOCKER-USER accept rule missing or stale")
	}
	if len(problems) == 0 {
		return Result{Detail: "rules match " + d.ContainerIP}, nil
	}
	res := Result{Changed: true, Detail: strings.Join(problems, "; ") + " -> " + d.ContainerIP}
	if dryRun {
		return res, nil
	}
	if _, err := r.Run.Run(ctx, d.Script(), "nft", "-f", "-"); err != nil {
		return res, err
	}
	for _, spec := range stale {
		if _, err := r.Run.Run(ctx, "", "iptables", append([]string{"-D", "DOCKER-USER"}, spec...)...); err != nil {
			return res, err
		}
	}
	if _, err := r.Run.Run(ctx, "", "iptables", "-I", "DOCKER-USER", "1", "-d", d.ContainerIP, "-m", "comment", "--comment", Tag, "-j", "ACCEPT"); err != nil {
		return res, err
	}
	res.Flushed = r.flushStale(ctx, d)
	return res, nil
}

// dockerUserState reports whether exactly one tagged accept rule for ip exists, and the specs of every tagged rule
// that must be removed (all of them when ip is not the only one).
func (r *Reconciler) dockerUserState(ctx context.Context, ip string) (ok bool, remove [][]string, err error) {
	out, err := r.Run.Run(ctx, "", "iptables", "-S", "DOCKER-USER")
	if err != nil {
		return false, nil, err
	}
	good := 0
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, Tag) || !strings.HasPrefix(line, "-A DOCKER-USER ") {
			continue
		}
		spec := strings.Fields(strings.TrimPrefix(line, "-A DOCKER-USER "))
		if strings.Contains(line, "-d "+ip+"/32 ") {
			good++
			if good == 1 {
				continue
			}
		}
		remove = append(remove, unquote(spec))
	}
	// A correct rule that is not first would be shadowed by Docker's own rules; this package inserts at 1.
	if good == 1 && len(remove) == 0 {
		return true, nil, nil
	}
	// Anything else: remove every tagged rule (including the one good one) and insert a fresh first rule.
	if good == 1 {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, Tag) && strings.Contains(line, "-d "+ip+"/32 ") && strings.HasPrefix(line, "-A DOCKER-USER ") {
				remove = append(remove, unquote(strings.Fields(strings.TrimPrefix(line, "-A DOCKER-USER "))))
				break
			}
		}
	}
	return false, remove, nil
}

func unquote(f []string) []string {
	out := make([]string, len(f))
	for i, s := range f {
		out[i] = strings.Trim(s, `"`)
	}
	return out
}

// flushStale removes conntrack entries that still send forwarded traffic to an old address. Rules only decide
// where NEW flows go: a UDP flow whose client keeps retrying from the same source port refreshes its entry
// forever, so after a repair the client would stay pinned to the dead address until it changed its port.
// It needs the conntrack tool; without it the stale flows age out on their own once the client goes quiet.
func (r *Reconciler) flushStale(ctx context.Context, d Desired) int {
	table, err := r.Run.Run(ctx, "", "cat", "/proc/net/nf_conntrack")
	if err != nil {
		return 0
	}
	n := 0
	for _, f := range StaleEntries(table, d) {
		if _, err := r.Run.Run(ctx, "", "conntrack", append([]string{"-D"}, f...)...); err == nil {
			n++
		}
	}
	return n
}

// StaleEntries lists conntrack delete arguments for forwarded flows whose reply side is not the container.
func StaleEntries(table string, d Desired) [][]string {
	pub := map[string]bool{}
	for _, a := range d.PublicAddrs {
		pub[a] = true
	}
	var out [][]string
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || (f[2] != "udp" && f[2] != "tcp") {
			continue
		}
		kv := map[string][]string{}
		for _, tok := range f {
			if k, v, ok := strings.Cut(tok, "="); ok {
				kv[k] = append(kv[k], v)
			}
		}
		if len(kv["src"]) < 2 || len(kv["dst"]) < 2 || len(kv["sport"]) < 1 || len(kv["dport"]) < 1 {
			continue
		}
		origSrc, origDst, replySrc := kv["src"][0], kv["dst"][0], kv["src"][1]
		dport, _ := strconv.Atoi(kv["dport"][0])
		excl := d.UDPExclude
		if f[2] == "tcp" {
			excl = d.TCPExclude
		}
		// Only flows that came in on the public address, were not for a port the host keeps, and were
		// translated to some address other than the container's: those are the stale mappings.
		if !pub[origDst] || containsPort(excl, dport) || replySrc == d.ContainerIP || replySrc == origDst {
			continue
		}
		out = append(out, []string{"-p", f[2], "--orig-src", origSrc, "--orig-dst", origDst, "--sport", kv["sport"][0], "--dport", kv["dport"][0]})
	}
	return out
}

// Tick runs a pass at most every Every, for a periodic caller. It returns a one-line message, empty when nothing
// changed.
func (r *Reconciler) Tick(now time.Time) string {
	every := r.Every
	if every == 0 {
		every = 10 * time.Second
	}
	if !r.last.IsZero() && now.Sub(r.last) < every {
		return ""
	}
	r.last = now
	if r.Run == nil {
		r.Run = ExecRunner{}
	}
	res, err := r.Reconcile(context.Background(), r.DryRun)
	switch {
	case err != nil:
		return "host-forward: " + err.Error()
	case res.Changed && r.DryRun:
		return "host-forward would repair: " + res.Detail
	case res.Changed:
		return fmt.Sprintf("host-forward repaired: %s (flushed %d stale flows)", res.Detail, res.Flushed)
	}
	return ""
}

// ---- parsing helpers (pure) ----

func parseDefaultDev(route string) string {
	f := strings.Fields(route)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}

func parseAddrs(out string) []string {
	var addrs []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i, tok := range f {
			if tok == "inet" && i+1 < len(f) {
				if p, err := netip.ParsePrefix(f[i+1]); err == nil {
					addrs = append(addrs, p.Addr().String())
				}
			}
		}
	}
	return sortedStrings(addrs)
}

func firstAddr(s string) string {
	for _, f := range strings.Fields(s) {
		if a, err := netip.ParseAddr(f); err == nil && a.Is4() {
			return a.String()
		}
	}
	return ""
}

// parseListening reads `ss -ltnH` / `ss -lunH`: the local address is the fourth column.
func parseListening(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if i := strings.LastIndex(f[3], ":"); i >= 0 {
			if p, err := strconv.Atoi(f[3][i+1:]); err == nil {
				ports = append(ports, p)
			}
		}
	}
	return ports
}

var reDockerPort = regexp.MustCompile(`:(\d+)(?:-(\d+))?->\S+/(tcp|udp)`)

// parseDockerPorts reads `docker ps --format {{.Ports}}`. Port ranges count in full (the script only counted the
// first port of a range).
func parseDockerPorts(out, proto string) []int {
	var ports []int
	for _, m := range reDockerPort.FindAllStringSubmatch(out, -1) {
		if m[3] != proto {
			continue
		}
		lo, _ := strconv.Atoi(m[1])
		hi := lo
		if m[2] != "" {
			hi, _ = strconv.Atoi(m[2])
		}
		for p := lo; p <= hi && p-lo < 65536; p++ {
			ports = append(ports, p)
		}
	}
	return ports
}

func unionPorts(lists ...[]int) []int {
	seen := map[int]bool{}
	var out []int
	for _, l := range lists {
		for _, p := range l {
			if p > 0 && p < 65536 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsPort(p []int, v int) bool {
	i := sort.SearchInts(p, v)
	return i < len(p) && p[i] == v
}
