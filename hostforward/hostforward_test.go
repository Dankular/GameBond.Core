package hostforward

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fake answers commands from a table and records every call.
type fake struct {
	out   map[string]string
	err   map[string]error
	calls []string
	stdin map[string]string
}

func (f *fake) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if f.stdin == nil {
		f.stdin = map[string]string{}
	}
	if stdin != "" {
		f.stdin[key] = stdin
	}
	for prefix, e := range f.err {
		if strings.HasPrefix(key, prefix) {
			return "", e
		}
	}
	for prefix, o := range f.out {
		if strings.HasPrefix(key, prefix) {
			return o, nil
		}
	}
	return "", nil
}

func (f *fake) ran(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// A host as Apps looked after its container moved from 10.0.8.2 to 10.0.3.2 and published 4433 instead of 4434.
func host(containerIP, liveTable, dockerUser, conntrack string) *fake {
	return &fake{out: map[string]string{
		"ip -4 route show default":    "default via 172.31.1.1 dev eth0 proto dhcp src 138.199.201.16 metric 100\n",
		"ip -4 -o addr show dev eth0": "2: eth0    inet 138.199.201.16/32 metric 100 scope global dynamic eth0\\       valid_lft 80000sec\n",
		"docker inspect":              containerIP + " \n",
		"ss -ltnH":                    "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 4096 127.0.0.1:8480 0.0.0.0:*\nLISTEN 0 4096 [::]:22 [::]:*\n",
		"ss -lunH":                    "UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\nUNCONN 0 0 0.0.0.0:4433 0.0.0.0:*\nUNCONN 0 0 [::]:4433 [::]:*\n",
		"docker ps":                   "0.0.0.0:443->443/tcp, 0.0.0.0:4433->4433/udp, [::]:4433->4433/udp\n0.0.0.0:5000-5002->5000-5002/udp\n",
		"nft list table":              liveTable,
		"iptables -S DOCKER-USER":     dockerUser,
		"cat /proc/net/nf_conntrack":  conntrack,
	}}
}

const staleTable = `table ip gamebond_exit {
	chain pre {
		type nat hook prerouting priority dstnat - 10; policy accept;
		iifname "eth0" ip daddr 138.199.201.16 tcp dport != { 22, 80, 443 } dnat to 10.0.8.2
		iifname "eth0" ip daddr 138.199.201.16 udp dport != { 68, 443, 546, 4434, 51820, 51821 } dnat to 10.0.8.2
	}
}
`

const staleUser = `-P DOCKER-USER ACCEPT
-A DOCKER-USER -s 195.154.119.136/32 -p udp -m comment --comment gamebond-backbone-peer -j ACCEPT
-A DOCKER-USER -d 10.0.8.2/32 -m comment --comment gamebond-reverse-forward -j ACCEPT
`

func TestDiscoverReadsTheHost(t *testing.T) {
	r := &Reconciler{Container: "gamebond-native-server-1", Run: host("10.0.3.2", "", "", "")}
	d, err := r.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.WAN != "eth0" || d.ContainerIP != "10.0.3.2" || len(d.PublicAddrs) != 1 || d.PublicAddrs[0] != "138.199.201.16" {
		t.Fatalf("%+v", d)
	}
	if got := portSet(d.UDPExclude); got != "68, 4433, 5000, 5001, 5002" {
		t.Fatalf("udp excludes (listening + docker, ranges in full): %s", got)
	}
	if got := portSet(d.TCPExclude); got != "22, 443, 8480" {
		t.Fatalf("tcp excludes: %s", got)
	}
}

func TestReconcileRepairsStaleRulesAfterAContainerMove(t *testing.T) {
	conn := "ipv4     2 udp      17 119 src=150.228.103.83 dst=138.199.201.16 sport=61749 dport=4433 src=10.0.8.2 dst=150.228.103.83 sport=4433 dport=61749 [ASSURED] mark=0 zone=0 use=2\n" +
		"ipv4     2 udp      17 119 src=85.255.237.103 dst=138.199.201.16 sport=17559 dport=9999 src=10.0.3.2 dst=85.255.237.103 sport=9999 dport=17559 [ASSURED] mark=0 zone=0 use=2\n"
	f := host("10.0.3.2", staleTable, staleUser, conn)
	r := &Reconciler{Container: "gamebond-native-server-1", Run: f}
	res, err := r.Reconcile(context.Background(), false)
	if err != nil || !res.Changed {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	script := f.stdin["nft -f -"]
	for _, want := range []string{"delete table ip gamebond_exit", `iifname "eth0"`, "dnat to 10.0.3.2", "udp dport != { 68, 4433, 5000, 5001, 5002 }"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "10.0.8.2") {
		t.Errorf("script still names the old address:\n%s", script)
	}
	if !f.ran("iptables -D DOCKER-USER -d 10.0.8.2/32") || !f.ran("iptables -I DOCKER-USER 1 -d 10.0.3.2") {
		t.Errorf("DOCKER-USER not repaired: %v", f.calls)
	}
	// 4433 is excluded (the host keeps it), so the stale flow on it is NOT flushed; the one the old rule would have
	// translated is only stale if it is for a forwarded port. Here the 4433 flow is excluded and 9999 is correct.
	if res.Flushed != 0 {
		t.Errorf("flushed %d, want 0 (excluded or already correct)", res.Flushed)
	}
}

func TestReconcileFlushesFlowsPinnedToTheOldAddress(t *testing.T) {
	conn := "ipv4     2 udp      17 119 src=1.2.3.4 dst=138.199.201.16 sport=40000 dport=9999 src=10.0.8.2 dst=1.2.3.4 sport=9999 dport=40000 [ASSURED] use=2\n"
	f := host("10.0.3.2", staleTable, staleUser, conn)
	res, err := (&Reconciler{Container: "c", Run: f}).Reconcile(context.Background(), false)
	if err != nil || res.Flushed != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if !f.ran("conntrack -D -p udp --orig-src 1.2.3.4 --orig-dst 138.199.201.16 --sport 40000 --dport 9999") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestReconcileIsANoOpWhenRulesMatch(t *testing.T) {
	f := host("10.0.3.2", "", "", "")
	r := &Reconciler{Container: "c", Run: f}
	d, _ := r.Discover(context.Background())
	// Feed back exactly what nft would list for the desired rules.
	f.out["nft list table"] = strings.NewReplacer(
		"10.0.8.2", "10.0.3.2", "{ 22, 80, 443 }", "{ "+portSet(d.TCPExclude)+" }",
		"{ 68, 443, 546, 4434, 51820, 51821 }", "{ "+portSet(d.UDPExclude)+" }").Replace(staleTable)
	f.out["iptables -S DOCKER-USER"] = "-P DOCKER-USER ACCEPT\n-A DOCKER-USER -d 10.0.3.2/32 -m comment --comment gamebond-reverse-forward -j ACCEPT\n"
	f.calls = nil
	res, err := r.Reconcile(context.Background(), false)
	if err != nil || res.Changed {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if f.ran("nft -f") || f.ran("iptables -I") || f.ran("iptables -D") {
		t.Fatalf("a matching host was modified: %v", f.calls)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	f := host("10.0.3.2", staleTable, staleUser, "")
	res, err := (&Reconciler{Container: "c", Run: f}).Reconcile(context.Background(), true)
	if err != nil || !res.Changed {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if f.ran("nft -f") || f.ran("iptables -I") || f.ran("iptables -D") {
		t.Fatalf("dry run mutated the host: %v", f.calls)
	}
}

func TestMissingTableIsInstalled(t *testing.T) {
	f := host("10.0.3.2", "", "-P DOCKER-USER ACCEPN\n", "")
	f.err = map[string]error{"nft list table": errors.New("No such file or directory")}
	res, err := (&Reconciler{Container: "c", Run: f}).Reconcile(context.Background(), false)
	if err != nil || !res.Changed || !f.ran("nft -f -") {
		t.Fatalf("res=%+v err=%v calls=%v", res, err, f.calls)
	}
}

func TestStoppedContainerLeavesTheRulesAlone(t *testing.T) {
	f := host("", staleTable, staleUser, "")
	_, err := (&Reconciler{Container: "c", Run: f}).Reconcile(context.Background(), false)
	if err == nil || f.ran("nft -f") || f.ran("iptables -D") {
		t.Fatalf("err=%v calls=%v", err, f.calls)
	}
}

func TestFailedDockerPsIsNotTreatedAsNoPublishedPorts(t *testing.T) {
	f := host("10.0.3.2", staleTable, staleUser, "")
	f.err = map[string]error{"docker ps": errors.New("cannot connect to the Docker daemon")}
	if _, err := (&Reconciler{Container: "c", Run: f}).Reconcile(context.Background(), false); err == nil || f.ran("nft -f") {
		t.Fatalf("rules were rewritten without Docker's port list: err=%v calls=%v", err, f.calls)
	}
}

func TestParseLiveRoundTripsAnNftListing(t *testing.T) {
	l := ParseLive(staleTable)
	if l.WAN != "eth0" || l.TCPTo != "10.0.8.2" || len(l.UDPExclude) != 6 || l.PublicAddrs[0] != "138.199.201.16" {
		t.Fatalf("%+v", l)
	}
	// nft may print consecutive ports as a range.
	if got := ParseLive(strings.Replace(staleTable, "{ 22, 80, 443 }", "{ 22, 80-82 }", 1)); portSet(got.TCPExclude) != "22, 80, 81, 82" {
		t.Fatalf("range not expanded: %v", got.TCPExclude)
	}
}

func TestTickRespectsItsInterval(t *testing.T) {
	f := host("10.0.3.2", staleTable, staleUser, "")
	r := &Reconciler{Container: "c", Run: f}
	now := testTime()
	if msg := r.Tick(now); !strings.Contains(msg, "repaired") {
		t.Fatalf("first pass: %q", msg)
	}
	n := len(f.calls)
	if msg := r.Tick(now.Add(3 * 1e9)); msg != "" || len(f.calls) != n {
		t.Fatalf("ran again inside the interval: %q", msg)
	}
}

func testTime() (t time.Time) { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }
