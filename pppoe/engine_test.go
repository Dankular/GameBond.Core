package pppoe

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// pair drives a client engine and a server engine back to back on fake time.
type pair struct {
	cli, srv *engine
	now      time.Time
	toSrv    [][2]any
	toCli    [][2]any
	mutate   func(toClient bool, proto uint16, body []byte) []byte
	drop     func(toClient bool, proto uint16, body []byte) bool
	cliDown  string
	srvDown  string
}

func newPair(cc, sc engineConfig) *pair {
	p := &pair{now: time.Unix(1000, 0)}
	seed := byte(1)
	rnd := func(b []byte) {
		for i := range b {
			b[i] = seed
			seed = seed*31 + 7
		}
	}
	cc.fillRandom, sc.fillRandom = rnd, rnd
	cc.ipv4, sc.ipv4 = true, true
	sc.server = true
	sc.secret = func(u string) (string, bool) {
		if u == "dan" {
			return "hunter2", true
		}
		return "", false
	}
	sc.assignLocal, sc.assignPeer = addrLocal, addrPeer
	sc.dns = []netip.Addr{dns1}
	cc.username, cc.password, cc.wantDNS = "dan", "hunter2", true
	p.cli = newEngine(cc, func(proto uint16, b []byte) { p.toSrv = append(p.toSrv, [2]any{proto, append([]byte(nil), b...)}) })
	p.srv = newEngine(sc, func(proto uint16, b []byte) { p.toCli = append(p.toCli, [2]any{proto, append([]byte(nil), b...)}) })
	p.cli.onDown = func(r string) { p.cliDown = r }
	p.srv.onDown = func(r string) { p.srvDown = r }
	return p
}

func (p *pair) pump() {
	for i := 0; i < 200 && (len(p.toSrv) > 0 || len(p.toCli) > 0); i++ {
		a, b := p.toSrv, p.toCli
		p.toSrv, p.toCli = nil, nil
		for _, m := range a {
			proto, body := m[0].(uint16), m[1].([]byte)
			if p.drop != nil && p.drop(false, proto, body) {
				continue
			}
			p.srv.Receive(p.now, proto, body)
		}
		for _, m := range b {
			proto, body := m[0].(uint16), m[1].([]byte)
			if p.drop != nil && p.drop(true, proto, body) {
				continue
			}
			if p.mutate != nil {
				body = p.mutate(true, proto, body)
			}
			p.cli.Receive(p.now, proto, body)
		}
	}
}

func (p *pair) run(d, step time.Duration) {
	for end := p.now.Add(d); p.now.Before(end); p.now = p.now.Add(step) {
		p.cli.Tick(p.now)
		p.srv.Tick(p.now)
		p.pump()
	}
}

func (p *pair) start() { p.cli.Start(p.now); p.srv.Start(p.now); p.pump() }

func TestEngineKeepaliveHoldsAndTimesOut(t *testing.T) {
	p := newPair(engineConfig{echoEvery: time.Second, echoFails: 3}, engineConfig{echoEvery: time.Second, echoFails: 3, auth: AuthCHAP})
	p.start()
	p.run(2*time.Second, 100*time.Millisecond)
	if !p.cli.Up() || !p.srv.Up() {
		t.Fatalf("not up: cli=%v srv=%v (%s/%s)", p.cli.phase, p.srv.phase, p.cliDown, p.srvDown)
	}
	// An idle but live link survives indefinitely: echoes are answered.
	p.run(60*time.Second, 100*time.Millisecond)
	if p.cli.phase == PhaseDead || p.srv.phase == PhaseDead {
		t.Fatalf("idle session died: %q / %q", p.cliDown, p.srvDown)
	}
	// Peer goes silent.
	p.drop = func(toClient bool, _ uint16, _ []byte) bool { return toClient }
	p.run(10*time.Second, 100*time.Millisecond)
	if p.cli.phase != PhaseDead || p.cliDown != "lcp echo timeout" {
		t.Fatalf("client phase %v reason %q", p.cli.phase, p.cliDown)
	}
}

func TestEngineMSCHAPv2RejectsServerWithoutMutualAuth(t *testing.T) {
	p := newPair(engineConfig{auth: AuthMSCHAPv2}, engineConfig{auth: AuthMSCHAPv2})
	p.mutate = func(toClient bool, proto uint16, body []byte) []byte {
		if proto == ProtoCHAP && body[0] == 3 { // corrupt the authenticator response in Success
			out := append([]byte(nil), body...)
			out[10] ^= 0x01 // inside the S=<hex> digest
			return out
		}
		return body
	}
	p.start()
	p.run(2*time.Second, 50*time.Millisecond)
	if p.cli.Up() || !strings.Contains(p.cliDown, "mutual authentication") {
		t.Fatalf("client accepted a server that failed mutual authentication: up=%v reason=%q", p.cli.Up(), p.cliDown)
	}
}

func TestEngineIPCPNaksUntilClientAgrees(t *testing.T) {
	p := newPair(engineConfig{}, engineConfig{auth: AuthPAP})
	p.start()
	p.run(time.Second, 50*time.Millisecond)
	l := p.cli.Lease()
	if !l.IPv4 || l.Local != addrPeer || l.Peer != addrLocal || len(l.DNS) != 1 || l.DNS[0] != dns1 {
		t.Fatalf("client lease %+v", l)
	}
	if sl := p.srv.Lease(); sl.Local != addrLocal || sl.Peer != addrPeer {
		t.Fatalf("server lease %+v", sl)
	}
}

func TestEngineClientRejectsUnofferedAuth(t *testing.T) {
	// Client only accepts PAP; server only offers CHAP: LCP cannot converge.
	p := newPair(engineConfig{auth: AuthPAP}, engineConfig{auth: AuthCHAP})
	p.start()
	p.run(time.Second, 50*time.Millisecond)
	if p.cli.Up() {
		t.Fatal("session came up although no common authentication method exists")
	}
}

func TestEngineProtocolReject(t *testing.T) {
	p := newPair(engineConfig{}, engineConfig{})
	p.start()
	p.run(time.Second, 50*time.Millisecond)
	before := len(p.toCli)
	p.cli.Receive(p.now, 0x1234, []byte{1, 2, 3})
	if len(p.toSrv) != before+1 || p.toSrv[len(p.toSrv)-1][0].(uint16) != ProtoLCP {
		t.Fatalf("no Protocol-Reject for unknown protocol")
	}
	c, _ := parseControl(p.toSrv[len(p.toSrv)-1][1].([]byte))
	if c.Code != CodeProtoRej || binary.BigEndian.Uint16(c.Data) != 0x1234 {
		t.Fatalf("reject %+v", c)
	}
}

func TestEngineMagicLoopDetected(t *testing.T) {
	// A looped line returns our own Configure-Request: the magic number clashes
	// and must be Nak'd with a different value rather than accepted.
	e := newEngine(engineConfig{ipv4: true}, func(uint16, []byte) {})
	e.Start(time.Unix(1, 0))
	_, nak, _ := e.lcpCheck([]Option{{5, []byte{byte(e.magic >> 24), byte(e.magic >> 16), byte(e.magic >> 8), byte(e.magic)}}})
	if len(nak) != 1 || binary.BigEndian.Uint32(nak[0].Value) == e.magic {
		t.Fatalf("magic clash not handled: %+v", nak)
	}
}

func TestWireRoundTripAndMalformed(t *testing.T) {
	f := Frame{Dst: Broadcast, Src: macClient, EtherType: EtherDiscovery, VLAN: 911, Code: CodePADI,
		Payload: MarshalTags([]Tag{{TagServiceName, []byte("x")}, {TagHostUniq, []byte{1, 2, 3}}})}
	g, err := ParseFrame(f.Marshal())
	if err != nil || g.VLAN != 911 || g.Code != CodePADI {
		t.Fatalf("round trip %+v %v", g, err)
	}
	tags, err := ParseTags(g.Payload)
	if err != nil || len(tags) != 2 || string(tags[0].Value) != "x" {
		t.Fatalf("tags %+v %v", tags, err)
	}
	// Truncations and corruptions must error or parse, never panic.
	raw := f.Marshal()
	for i := 0; i < len(raw); i++ {
		_, _ = ParseFrame(raw[:i])
	}
	for i := range raw {
		c := append([]byte(nil), raw...)
		c[i] ^= 0xff
		if g, err := ParseFrame(c); err == nil {
			_, _ = ParseTags(g.Payload)
		}
	}
	if _, err := ParseTags([]byte{0x01, 0x01, 0x00, 0x09, 1}); err == nil {
		t.Fatal("overrunning tag accepted")
	}
	if _, _, err := parsePPP([]byte{0xff, 0x03, 0x00, 0x21, 0x45}); err != nil {
		t.Fatal("address/control prefix not tolerated")
	}
}

func TestClampMSS(t *testing.T) {
	// 20-byte IPv4 + 24-byte TCP SYN with MSS 1460 and NOP/wscale padding.
	pkt := make([]byte, 44)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], 44)
	pkt[8], pkt[9] = 64, 6
	copy(pkt[12:], []byte{10, 0, 0, 2, 93, 184, 216, 34})
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = 6 << 4
	tcp[13] = 0x02
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:], 1460)
	if !ClampMSS(pkt, 1492) {
		t.Fatal("MSS 1460 over a 1492 link must be clamped to 1452")
	}
	if got := binary.BigEndian.Uint16(tcp[22:]); got != 1452 {
		t.Fatalf("MSS %d", got)
	}
	var ph [12]byte
	copy(ph[0:8], pkt[12:20])
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:], 24)
	if ipChecksum(append(ph[:], tcp[:24]...)) != 0 {
		t.Fatal("TCP checksum invalid after clamp")
	}
	if ClampMSS(pkt, 1492) {
		t.Fatal("already-small MSS must be left alone")
	}
	pkt[33] = 0x10 // ACK only, not SYN
	binary.BigEndian.PutUint16(tcp[22:], 1460)
	if ClampMSS(pkt, 1492) {
		t.Fatal("non-SYN packet modified")
	}
}
