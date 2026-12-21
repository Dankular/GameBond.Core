package pppoe

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

var (
	addrLocal = netip.MustParseAddr("10.64.0.1")
	addrPeer  = netip.MustParseAddr("10.64.0.77")
	dns1      = netip.MustParseAddr("9.9.9.9")
	dns2      = netip.MustParseAddr("149.112.112.112")
)

type rig struct {
	cli    *Client
	srv    *Server
	cio    *pipeIO
	sio    *pipeIO
	cancel context.CancelFunc
	udp    *UDPNet
	events chan string
	hook   atomic.Pointer[func(*ServerSession, []byte)]
}

func fast(c *Config) {
	c.EchoInterval = 80 * time.Millisecond
	c.EchoFailures = 3
	c.RestartInterval = 40 * time.Millisecond
	c.DiscoveryWait = 60 * time.Millisecond
	c.BackoffMin = 20 * time.Millisecond
	c.BackoffMax = 80 * time.Millisecond
}

func newRig(t *testing.T, mc func(*Config), ms func(*ServerConfig)) *rig {
	t.Helper()
	cio, sio := pipePair(macClient, macServer)
	cc := Config{IO: cio, Username: "dan", Password: "hunter2"}
	fast(&cc)
	sc := ServerConfig{IO: sio, Secret: func(u string) (string, bool) {
		if u == "dan" {
			return "hunter2", true
		}
		return "", false
	}, Local: addrLocal, Pool: []netip.Addr{addrPeer, netip.MustParseAddr("10.64.0.78")}, DNS: []netip.Addr{dns1, dns2},
		EchoInterval: 80 * time.Millisecond, EchoFailures: 3, RestartInterval: 40 * time.Millisecond}
	if mc != nil {
		mc(&cc)
	}
	if ms != nil {
		ms(&sc)
	}
	r := &rig{cio: cio, sio: sio, events: make(chan string, 64)}
	var err error
	if r.cli, err = NewClient(cc); err != nil {
		t.Fatal(err)
	}
	userOnPkt := sc.OnPacket
	sc.OnPacket = func(s *ServerSession, p []byte) {
		if h := r.hook.Load(); h != nil {
			(*h)(s, p)
			return
		}
		if userOnPkt != nil {
			userOnPkt(s, p)
			return
		}
		if rep := echoUDPPacket(p); rep != nil {
			_ = s.Send(rep)
		}
	}
	if r.srv, err = NewServer(sc); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go r.srv.Run(ctx)
	go r.cli.Run(ctx)
	t.Cleanup(cancel)
	return r
}

func (r *rig) up(t *testing.T) Lease {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := r.cli.WaitUp(ctx)
	if err != nil {
		st, _ := r.cli.State()
		t.Fatalf("session did not come up (state %s): %v", st, err)
	}
	return l
}

// echoUDPPacket swaps addresses and ports of a UDP packet and returns the reply.
func echoUDPPacket(p []byte) []byte {
	if len(p) < 28 || p[9] != 17 {
		return nil
	}
	out := append([]byte(nil), p...)
	copy(out[12:16], p[16:20])
	copy(out[16:20], p[12:16])
	copy(out[20:22], p[22:24])
	copy(out[22:24], p[20:22])
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:], ipChecksum(out[:20]))
	out[26], out[27] = 0, 0
	src, dst := netip.AddrFrom4([4]byte(out[12:16])), netip.AddrFrom4([4]byte(out[16:20]))
	binary.BigEndian.PutUint16(out[26:], udpChecksum(src, dst, out[20:]))
	return out
}

func TestSessionAuthMethods(t *testing.T) {
	cases := []struct {
		name         string
		cli, srvAuth AuthMethod
	}{
		{"PAP", AuthPAP, AuthPAP},
		{"CHAP-MD5", AuthCHAP, AuthCHAP},
		{"MS-CHAPv2", AuthMSCHAPv2, AuthMSCHAPv2},
		{"server offers CHAP, client takes any", AuthAny, AuthCHAP},
		{"server offers PAP, client any", AuthAny, AuthPAP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, func(c *Config) { c.Auth = tc.cli }, func(s *ServerConfig) { s.Auth = tc.srvAuth })
			l := r.up(t)
			if l.Local != addrPeer || l.Peer != addrLocal {
				t.Fatalf("addresses local=%v peer=%v", l.Local, l.Peer)
			}
			if len(l.DNS) != 2 || l.DNS[0] != dns1 || l.DNS[1] != dns2 {
				t.Fatalf("dns %v", l.DNS)
			}
			if l.MTU != 1492 {
				t.Fatalf("mtu %d", l.MTU)
			}
		})
	}
}

func TestUDPOverSession(t *testing.T) {
	r := newRig(t, nil, nil)
	l := r.up(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := NewUDPNet(ctx, r.cli)
	s, err := n.ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.AddrPortFrom(addrLocal, 4242)
	payload := []byte("first packet wins")
	if _, err := s.WriteToUDPAddrPort(payload, dst); err != nil {
		t.Fatal(err)
	}
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2000)
	nr, from, err := s.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:nr]) != string(payload) || from != dst {
		t.Fatalf("echo: n=%d from=%v err=%v", nr, from, err)
	}
	if s.LocalAddr().(interface{ String() string }).String() == "" || l.Local != addrPeer {
		t.Fatal("bad local address")
	}
	// A full-MTU datagram fits; one byte more is refused.
	big := make([]byte, 1492-28)
	if _, err := s.WriteToUDPAddrPort(big, dst); err != nil {
		t.Fatalf("MTU-sized datagram: %v", err)
	}
	if _, err := s.WriteToUDPAddrPort(make([]byte, 1492-28+1), dst); err != ErrTooBig {
		t.Fatalf("oversize: %v", err)
	}
	// ICMP echo requests from the concentrator are answered by the userspace stack.
	got := make(chan []byte, 1)
	ss := r.srv.Sessions()[0]
	hook := func(_ *ServerSession, p []byte) {
		if p[9] == 1 && p[20] == 0 {
			select {
			case got <- append([]byte(nil), p...):
			default:
			}
		}
	}
	r.hook.Store(&hook)
	ic := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1, 'x'}
	binary.BigEndian.PutUint16(ic[2:], ipChecksum(ic))
	req := (&UDPNet{c: r.cli}).buildIP(addrLocal, l.Local, 1, ic)
	if err := ss.Send(req); err != nil {
		t.Fatal(err)
	}
	select {
	case rep := <-got:
		if ipChecksum(rep[:20]) != 0 || ipChecksum(rep[20:]) != 0 || rep[24] != 0x12 || rep[25] != 0x34 {
			t.Fatalf("bad echo reply % x", rep)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no ICMP echo reply")
	}
}

func TestAuthFailureNeverComesUp(t *testing.T) {
	for _, m := range []AuthMethod{AuthPAP, AuthCHAP, AuthMSCHAPv2} {
		r := newRig(t, func(c *Config) { c.Password = "wrong" }, func(s *ServerConfig) { s.Auth = m })
		waitFor(t, "second attempt after rejection", 5*time.Second, func() bool { return r.cli.Attempts() >= 2 })
		if st, _ := r.cli.State(); st == StateUp {
			t.Fatalf("method %d: came up with a wrong password", m)
		}
		if len(r.srv.Sessions()) > 0 && r.srv.Sessions()[0].Lease.IPv4 {
			t.Fatal("server opened IPCP for an unauthenticated client")
		}
		r.cancel()
	}
}

func TestReconnectAfterPADT(t *testing.T) {
	r := newRig(t, nil, nil)
	r.up(t)
	first := r.cli.Attempts()
	r.srv.Sessions()[0].Kick()
	waitFor(t, "client to notice PADT and reconnect", 5*time.Second, func() bool {
		st, _ := r.cli.State()
		return r.cli.Attempts() > first && st == StateUp
	})
	if got := len(r.srv.Sessions()); got != 1 {
		t.Fatalf("server has %d sessions after re-dial", got)
	}
	// The address returns to the pool and is handed out again.
	if _, l := r.cli.State(); l.Local != addrPeer {
		t.Fatalf("address after redial %v", l.Local)
	}
}

func TestDeadPeerDetectedByEcho(t *testing.T) {
	r := newRig(t, nil, nil)
	r.up(t)
	first := r.cli.Attempts()
	// Concentrator goes silent: nothing it sends reaches the client.
	r.sio.setFilter(func([]byte) bool { return false })
	waitFor(t, "echo timeout to drop the session", 5*time.Second, func() bool { return r.cli.Attempts() > first })
	if err := r.cli.WritePacket([]byte{0x45}); err == nil {
		if st, _ := r.cli.State(); st == StateUp {
			t.Fatal("still up with a dead peer")
		}
	}
}

func TestDiscoverySurvivesLoss(t *testing.T) {
	r := newRig(t, nil, nil)
	var drop atomic.Int32
	r.sio.setFilter(func(f []byte) bool { // lose the first PADO and the first PADS
		fr, err := ParseFrame(f)
		if err == nil && fr.EtherType == EtherDiscovery && (fr.Code == CodePADO || fr.Code == CodePADS) && drop.Load() < 2 {
			drop.Add(1)
			return false
		}
		return true
	})
	r.up(t)
	if drop.Load() != 2 {
		t.Fatalf("filter dropped %d frames", drop.Load())
	}
}

func TestLCPRetransmitSurvivesLoss(t *testing.T) {
	r := newRig(t, nil, nil)
	var lost atomic.Int32
	r.cio.setFilter(func(f []byte) bool { // lose the client's first three PPP frames
		fr, err := ParseFrame(f)
		if err == nil && fr.EtherType == EtherSession && lost.Load() < 3 {
			lost.Add(1)
			return false
		}
		return true
	})
	r.up(t)
	if lost.Load() != 3 {
		t.Fatalf("filter dropped %d", lost.Load())
	}
}

func TestVLAN(t *testing.T) {
	r := newRig(t, func(c *Config) { c.VLAN = 911 }, func(s *ServerConfig) { s.VLAN = 911 })
	var tagged, untagged atomic.Int32
	r.cio.setFilter(func(f []byte) bool {
		if fr, err := ParseFrame(f); err == nil {
			if fr.VLAN == 911 {
				tagged.Add(1)
			} else {
				untagged.Add(1)
			}
		}
		return true
	})
	r.up(t)
	if tagged.Load() == 0 || untagged.Load() != 0 {
		t.Fatalf("tagged=%d untagged=%d", tagged.Load(), untagged.Load())
	}
	// Different VLAN on the concentrator: nothing is ever heard.
	r2 := newRig(t, func(c *Config) { c.VLAN = 911 }, func(s *ServerConfig) { s.VLAN = 10 })
	time.Sleep(400 * time.Millisecond)
	if st, _ := r2.cli.State(); st == StateUp {
		t.Fatal("came up across a VLAN mismatch")
	}
}

func TestBabyJumboMTU(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MTU = 1500 }, func(s *ServerConfig) { s.MTU = 1500 })
	if l := r.up(t); l.MTU != 1500 {
		t.Fatalf("RFC 4638 negotiated MTU %d", l.MTU)
	}
	r2 := newRig(t, func(c *Config) { c.MTU = 1500 }, nil) // concentrator does not echo the tag
	if l := r2.up(t); l.MTU != 1492 {
		t.Fatalf("fallback MTU %d", l.MTU)
	}
}

func TestServiceAndACNameFilters(t *testing.T) {
	r := newRig(t, func(c *Config) { c.ServiceName = "internet" }, func(s *ServerConfig) { s.ServiceNames = []string{"internet", "iptv"}; s.ACName = "bras1" })
	r.up(t)
	r2 := newRig(t, func(c *Config) { c.ServiceName = "voip" }, func(s *ServerConfig) { s.ServiceNames = []string{"internet"} })
	time.Sleep(500 * time.Millisecond)
	if st, _ := r2.cli.State(); st == StateUp {
		t.Fatal("came up with an unserved service name")
	}
	r3 := newRig(t, func(c *Config) { c.ACName = "other" }, func(s *ServerConfig) { s.ACName = "bras1" })
	time.Sleep(500 * time.Millisecond)
	if st, _ := r3.cli.State(); st == StateUp {
		t.Fatal("came up to the wrong access concentrator")
	}
}

func TestIPv6CP(t *testing.T) {
	r := newRig(t, func(c *Config) { c.IPv6 = true }, func(s *ServerConfig) { s.IPv6 = true })
	waitFor(t, "IPv6CP", 5*time.Second, func() bool { _, l := r.cli.State(); return l.IPv4 && l.IPv6 })
	_, l := r.cli.State()
	if l.LocalIID == ([8]byte{}) || l.PeerIID == ([8]byte{}) || l.LocalIID == l.PeerIID {
		t.Fatalf("identifiers local=%x peer=%x", l.LocalIID, l.PeerIID)
	}
	if !l.LinkLocalV6().IsLinkLocalUnicast() {
		t.Fatalf("link-local %v", l.LinkLocalV6())
	}
	// Client wants v6, server does not: IPv4 still comes up, IPv6 is rejected.
	r2 := newRig(t, func(c *Config) { c.IPv6 = true }, nil)
	l2 := r2.up(t)
	time.Sleep(300 * time.Millisecond)
	if _, l2 = r2.cli.State(); !l2.IPv4 || l2.IPv6 {
		t.Fatalf("v4=%v v6=%v", l2.IPv4, l2.IPv6)
	}
}

func TestPoolExhaustionAndRelease(t *testing.T) {
	cio, sio := pipePair(macClient, macServer)
	hub := newHub(sio)
	second := hub.attach([6]byte{2, 0, 0, 0, 0, 9})
	_ = cio
	srv, err := NewServer(ServerConfig{IO: hub.serverIO(), Secret: func(string) (string, bool) { return "pw", true },
		Local: addrLocal, Pool: []netip.Addr{addrPeer}, RestartInterval: 40 * time.Millisecond, EchoInterval: 80 * time.Millisecond, EchoFailures: 3})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)
	mk := func(ctx context.Context, io FrameIO) *Client {
		c := Config{IO: io, Username: "u", Password: "pw"}
		fast(&c)
		cl, err := NewClient(c)
		if err != nil {
			t.Fatal(err)
		}
		go cl.Run(ctx)
		return cl
	}
	actx, acancel := context.WithCancel(ctx)
	a := mk(actx, hub.attach([6]byte{2, 0, 0, 0, 0, 8}))
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if _, err := a.WaitUp(wctx); err != nil {
		t.Fatal("first client:", err)
	}
	b := mk(ctx, second)
	time.Sleep(600 * time.Millisecond)
	if st, _ := b.State(); st == StateUp {
		t.Fatal("second client got an address from an exhausted pool")
	}
	acancel() // first client hangs up (PADT); its address returns to the pool
	waitFor(t, "second client to get the freed address", 8*time.Second, func() bool {
		st, l := b.State()
		return st == StateUp && l.Local == addrPeer
	})
}
