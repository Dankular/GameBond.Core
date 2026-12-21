package pppoe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Phase is the PPP phase (RFC 1661 section 3.2).
type Phase int

const (
	PhaseDead Phase = iota
	PhaseEstablish
	PhaseAuthenticate
	PhaseNetwork
	PhaseTerminate
)

func (p Phase) String() string {
	return [...]string{"dead", "establish", "authenticate", "network", "terminate"}[p]
}

// Lease is what the peer negotiated for this session.
type Lease struct {
	Local, Peer netip.Addr   // IPv4 addresses (zero when IPv4 is not open)
	DNS         []netip.Addr // from IPCP options 129 and 131
	MTU         int          // largest IP packet we may send
	LocalIID    [8]byte      // IPv6CP interface identifiers (zero when closed)
	PeerIID     [8]byte
	IPv4, IPv6  bool // which network protocols are open
	PeerName    string
}

// LinkLocalV6 returns our fe80::/64 address built from the negotiated identifier.
func (l Lease) LinkLocalV6() netip.Addr { return linkLocal(l.LocalIID) }

// PeerLinkLocalV6 returns the peer's fe80::/64 address.
func (l Lease) PeerLinkLocalV6() netip.Addr { return linkLocal(l.PeerIID) }

func linkLocal(iid [8]byte) netip.Addr {
	var a [16]byte
	a[0], a[1] = 0xfe, 0x80
	copy(a[8:], iid[:])
	return netip.AddrFrom16(a)
}

type engineConfig struct {
	server   bool
	username string // client credentials
	password string
	auth     AuthMethod // client: accepted methods; server: offered methods
	secret   func(user string) (string, bool)

	mru         int // our MRU; 0 means 1492
	maxMRU      int // upper bound for the peer's MRU we accept (the PPPoE payload limit minus 2)
	echoEvery   time.Duration
	echoFails   int
	restart     time.Duration
	maxConfig   int
	wantDNS     bool
	ipv4, ipv6  bool
	assignLocal netip.Addr // server: our address
	assignPeer  netip.Addr // server: address given to the client
	dns         []netip.Addr
	fillRandom  func([]byte)
}

type engine struct {
	cfg  engineConfig
	send func(proto uint16, payload []byte)

	phase    Phase
	lcp, ip4 *ncp
	ip6      *ncp

	magic, peerMagic uint32
	mru, peerMRU     int
	peerAuth         AuthMethod // method we must answer (client) or that was agreed (server)
	authPending      bool
	authDone         bool
	authID           byte
	authTries        int
	authDeadline     time.Time
	chal             []byte // server: outstanding challenge
	chalID           byte
	peerChallengeOut []byte // client MSCHAPv2 peer challenge awaiting verification
	ntOut            []byte
	authChallengeIn  []byte
	peerName         string

	lease     Lease
	localIP   netip.Addr
	dnsWanted [2]netip.Addr
	ipRej     map[byte]bool
	v6Rej     bool

	nextEcho   time.Time
	lastRx     time.Time
	echoMissed int
	echoID     byte

	failed  string
	onState func()
	onPkt   func(proto uint16, pkt []byte)
	onDown  func(reason string)
}

var errAuthFailed = errors.New("authentication failed")

func newEngine(cfg engineConfig, send func(uint16, []byte)) *engine {
	if cfg.mru == 0 {
		cfg.mru = 1492
	}
	if cfg.maxMRU == 0 {
		cfg.maxMRU = 1492
	}
	if cfg.restart == 0 {
		cfg.restart = 3 * time.Second
	}
	if cfg.maxConfig == 0 {
		cfg.maxConfig = 10
	}
	if cfg.echoEvery == 0 {
		cfg.echoEvery = 10 * time.Second
	}
	if cfg.echoFails == 0 {
		cfg.echoFails = 4
	}
	if cfg.auth == 0 {
		cfg.auth = AuthAny
	}
	if cfg.fillRandom == nil {
		cfg.fillRandom = func(b []byte) { _, _ = rand.Read(b) }
	}
	e := &engine{cfg: cfg, send: send, ipRej: map[byte]bool{}}
	e.lcp = &ncp{e: e, proto: ProtoLCP, name: "LCP"}
	e.ip4 = &ncp{e: e, proto: ProtoIPCP, name: "IPCP"}
	e.ip6 = &ncp{e: e, proto: ProtoIPv6CP, name: "IPv6CP"}
	e.lcp.build, e.lcp.onNak, e.lcp.check, e.lcp.opened = e.lcpBuild, e.lcpNak, e.lcpCheck, e.lcpOpened
	e.ip4.build, e.ip4.onNak, e.ip4.check, e.ip4.opened = e.ipcpBuild, e.ipcpNak, e.ipcpCheck, e.ncpOpened
	e.ip6.build, e.ip6.onNak, e.ip6.check, e.ip6.opened = e.ip6Build, e.ip6Nak, e.ip6Check, e.ncpOpened
	return e
}

func (e *engine) rnd32() uint32 {
	var b [4]byte
	for {
		e.cfg.fillRandom(b[:])
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v
		}
	}
}

// Start begins LCP negotiation.
func (e *engine) Start(now time.Time) {
	e.phase = PhaseEstablish
	e.magic = e.rnd32()
	e.mru = e.cfg.mru
	e.lastRx = now
	e.lcp.start(now)
}

func (e *engine) fail(reason string) {
	if e.phase == PhaseDead {
		return
	}
	e.phase = PhaseDead
	e.failed = reason
	if e.onDown != nil {
		e.onDown(reason)
	}
}

// Close sends LCP Terminate-Request and ends the session.
func (e *engine) Close(now time.Time) {
	if e.phase == PhaseDead {
		return
	}
	e.send(ProtoLCP, Control{Code: CodeTermReq, ID: e.lcp.nextID(), Data: []byte("User request")}.marshal())
	e.fail("closed locally")
}

// Lease returns the negotiated parameters so far.
func (e *engine) Lease() Lease {
	l := e.lease
	l.IPv4, l.IPv6 = e.ip4.isOpen(), e.ip6.isOpen()
	l.PeerName = e.peerName
	return l
}

// Up reports whether at least one enabled network protocol is open.
func (e *engine) Up() bool {
	return e.phase == PhaseNetwork && (e.ip4.isOpen() || e.ip6.isOpen())
}

// SendPacket transmits an IP (v4 or v6, by version nibble) packet.
func (e *engine) SendPacket(pkt []byte) error {
	if !e.Up() || len(pkt) == 0 {
		return errors.New("pppoe: session not up")
	}
	switch pkt[0] >> 4 {
	case 4:
		if !e.ip4.isOpen() {
			return errors.New("pppoe: IPv4 not negotiated")
		}
		e.send(ProtoIP, pkt)
	case 6:
		if !e.ip6.isOpen() {
			return errors.New("pppoe: IPv6 not negotiated")
		}
		e.send(ProtoIPv6, pkt)
	default:
		return errors.New("pppoe: not an IP packet")
	}
	return nil
}

// Receive handles one PPP frame.
func (e *engine) Receive(now time.Time, proto uint16, body []byte) {
	if e.phase == PhaseDead {
		return
	}
	e.lastRx, e.echoMissed = now, 0
	switch proto {
	case ProtoLCP:
		e.recvLCP(now, body)
	case ProtoPAP:
		e.recvPAP(now, body)
	case ProtoCHAP:
		e.recvCHAP(now, body)
	case ProtoIPCP:
		if e.phase == PhaseNetwork && e.cfg.ipv4 {
			e.ip4.receive(now, body)
		}
	case ProtoIPv6CP:
		if e.phase == PhaseNetwork && e.cfg.ipv6 && !e.v6Rej {
			e.ip6.receive(now, body)
		} else if e.phase == PhaseNetwork {
			e.send(ProtoLCP, Control{Code: CodeProtoRej, ID: e.lcp.nextID(), Data: append([]byte{byte(proto >> 8), byte(proto)}, body...)}.marshal())
		}
	case ProtoIP:
		if e.ip4.isOpen() && e.onPkt != nil {
			e.onPkt(proto, body)
		}
	case ProtoIPv6:
		if e.ip6.isOpen() && e.onPkt != nil {
			e.onPkt(proto, body)
		}
	default:
		if e.lcp.isOpen() {
			e.send(ProtoLCP, Control{Code: CodeProtoRej, ID: e.lcp.nextID(), Data: append([]byte{byte(proto >> 8), byte(proto)}, body...)}.marshal())
		}
	}
}

// Tick drives retransmission, keepalive and authentication timers.
func (e *engine) Tick(now time.Time) {
	if e.phase == PhaseDead {
		return
	}
	e.lcp.tick(now)
	if e.phase == PhaseDead {
		return
	}
	if e.phase == PhaseAuthenticate && e.authPending && !now.Before(e.authDeadline) {
		e.authRetry(now)
	}
	if e.phase == PhaseNetwork {
		if e.cfg.ipv4 {
			e.ip4.tick(now)
		}
		if e.cfg.ipv6 && !e.v6Rej {
			e.ip6.tick(now)
		}
	}
	if e.phase >= PhaseAuthenticate && e.phase != PhaseTerminate && !now.Before(e.nextEcho) {
		if !e.lastRx.IsZero() && now.Sub(e.lastRx) >= e.cfg.echoEvery {
			e.echoMissed++
			if e.echoMissed > e.cfg.echoFails {
				e.fail("lcp echo timeout")
				return
			}
		}
		e.echoID++
		var d [4]byte
		binary.BigEndian.PutUint32(d[:], e.magic)
		e.send(ProtoLCP, Control{Code: CodeEchoReq, ID: e.echoID, Data: d[:]}.marshal())
		e.nextEcho = now.Add(e.cfg.echoEvery)
	}
}

// ---- LCP -------------------------------------------------------------------

func authPref(m AuthMethod) []AuthMethod {
	var out []AuthMethod
	for _, a := range []AuthMethod{AuthMSCHAPv2, AuthCHAP, AuthPAP} {
		if m&a != 0 {
			out = append(out, a)
		}
	}
	return out
}

func authOption(m AuthMethod) Option {
	switch m {
	case AuthPAP:
		return Option{Type: 3, Value: []byte{0xc0, 0x23}}
	case AuthCHAP:
		return Option{Type: 3, Value: []byte{0xc2, 0x23, chapMD5}}
	default:
		return Option{Type: 3, Value: []byte{0xc2, 0x23, chapMSCHAP2}}
	}
}

func (e *engine) lcpBuild() []Option {
	var o []Option
	if e.mru != 1500 {
		o = append(o, Option{1, []byte{byte(e.mru >> 8), byte(e.mru)}})
	}
	if e.cfg.server {
		if e.peerAuth == 0 {
			if p := authPref(e.cfg.auth); len(p) > 0 {
				e.peerAuth = p[0]
			}
		}
		if e.peerAuth != 0 {
			o = append(o, authOption(e.peerAuth))
		}
	}
	var m [4]byte
	binary.BigEndian.PutUint32(m[:], e.magic)
	return append(o, Option{5, m[:]})
}

func (e *engine) lcpNak(opts []Option) {
	for _, o := range opts {
		switch o.Type {
		case 1:
			if len(o.Value) == 2 {
				if v := int(binary.BigEndian.Uint16(o.Value)); v >= 576 && v <= e.cfg.maxMRU {
					e.mru = v
				}
			}
		case 3:
			if e.cfg.server {
				if m, ok := parseAuthOption(o.Value); ok && e.cfg.auth&m != 0 {
					e.peerAuth = m
				}
			}
		case 5:
			e.magic = e.rnd32()
		}
	}
}

func parseAuthOption(v []byte) (AuthMethod, bool) {
	if len(v) < 2 {
		return 0, false
	}
	switch binary.BigEndian.Uint16(v) {
	case ProtoPAP:
		return AuthPAP, len(v) == 2
	case ProtoCHAP:
		if len(v) == 3 && v[2] == chapMD5 {
			return AuthCHAP, true
		}
		if len(v) == 3 && v[2] == chapMSCHAP2 {
			return AuthMSCHAPv2, true
		}
	}
	return 0, false
}

func (e *engine) lcpCheck(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		switch o.Type {
		case 1: // MRU
			if len(o.Value) != 2 {
				rej = append(rej, o)
				continue
			}
			v := int(binary.BigEndian.Uint16(o.Value))
			if v < 576 {
				nak = append(nak, Option{1, []byte{byte(e.cfg.maxMRU >> 8), byte(e.cfg.maxMRU)}})
				continue
			}
			e.peerMRU = v
			ack = append(ack, o)
		case 3: // authentication protocol
			if e.cfg.server {
				rej = append(rej, o)
				continue
			}
			m, ok := parseAuthOption(o.Value)
			if ok && e.cfg.auth&m != 0 {
				e.peerAuth = m
				ack = append(ack, o)
				continue
			}
			if p := authPref(e.cfg.auth); len(p) > 0 {
				nak = append(nak, authOption(p[0]))
			} else {
				rej = append(rej, o)
			}
		case 5: // magic number
			if len(o.Value) != 4 {
				rej = append(rej, o)
				continue
			}
			v := binary.BigEndian.Uint32(o.Value)
			if v == e.magic { // looped back line
				var m [4]byte
				binary.BigEndian.PutUint32(m[:], e.rnd32())
				nak = append(nak, Option{5, m[:]})
				continue
			}
			e.peerMagic = v
			ack = append(ack, o)
		default: // includes PFC (7) and ACFC (8): PPPoE never uses them
			rej = append(rej, o)
		}
	}
	return
}

func (e *engine) lcpOpened(now time.Time) {
	if e.peerMRU == 0 {
		e.peerMRU = 1500
	}
	mtu := min(e.peerMRU, e.cfg.maxMRU)
	e.lease.MTU = mtu
	e.nextEcho = now.Add(e.cfg.echoEvery)
	e.lastRx = now
	e.phase = PhaseAuthenticate
	switch {
	case e.cfg.server && e.peerAuth == AuthPAP:
		e.authPending = false // wait for the client's request
	case e.cfg.server && (e.peerAuth == AuthCHAP || e.peerAuth == AuthMSCHAPv2):
		e.sendChallenge(now)
	case e.cfg.server:
		e.authDone = true
		e.startNetwork(now)
	case !e.cfg.server && e.peerAuth == AuthPAP:
		e.authPending = true
		e.authTries = 0
		e.authRetry(now)
	case !e.cfg.server && e.peerAuth == 0:
		e.authDone = true
		e.startNetwork(now)
	}
}

func (e *engine) recvLCP(now time.Time, body []byte) {
	c, err := parseControl(body)
	if err != nil {
		return
	}
	switch c.Code {
	case CodeConfReq, CodeConfAck, CodeConfNak, CodeConfRej:
		wasOpen := e.lcp.isOpen()
		e.lcp.receive(now, body)
		if wasOpen && !e.lcp.isOpen() && e.phase != PhaseDead { // renegotiation
			e.phase = PhaseEstablish
		}
	case CodeTermReq:
		e.send(ProtoLCP, Control{Code: CodeTermAck, ID: c.ID}.marshal())
		e.fail("peer terminated: " + string(c.Data))
	case CodeTermAck:
		if e.phase == PhaseTerminate {
			e.fail("terminated")
		}
	case CodeEchoReq:
		if e.lcp.isOpen() {
			var d [4]byte
			binary.BigEndian.PutUint32(d[:], e.magic)
			e.send(ProtoLCP, Control{Code: CodeEchoRep, ID: c.ID, Data: append(d[:], tail(c.Data, 4)...)}.marshal())
		}
	case CodeProtoRej:
		if len(c.Data) >= 2 {
			switch binary.BigEndian.Uint16(c.Data) {
			case ProtoIPv6CP:
				e.v6Rej = true
				e.ip6.state = ncpClosed
				e.maybeChanged()
			case ProtoIPCP:
				e.fail("peer rejected IPCP")
			}
		}
	case CodeCodeRej, CodeEchoRep, CodeDiscardReq:
	default:
		e.send(ProtoLCP, Control{Code: CodeCodeRej, ID: e.lcp.nextID(), Data: body}.marshal())
	}
}

func tail(b []byte, n int) []byte {
	if len(b) <= n {
		return nil
	}
	return b[n:]
}

// ---- authentication ---------------------------------------------------------

func (e *engine) authRetry(now time.Time) {
	if e.authTries >= e.cfg.maxConfig {
		e.fail("authentication timed out")
		return
	}
	e.authTries++
	e.authDeadline = now.Add(e.cfg.restart)
	if !e.cfg.server && e.peerAuth == AuthPAP {
		e.authID++
		u, p := []byte(e.cfg.username), []byte(e.cfg.password)
		d := append([]byte{byte(len(u))}, u...)
		d = append(d, byte(len(p)))
		d = append(d, p...)
		e.send(ProtoPAP, Control{Code: 1, ID: e.authID, Data: d}.marshal())
		return
	}
	if e.cfg.server {
		e.sendChallengeAgain()
	}
}

func (e *engine) sendChallenge(now time.Time) {
	n := 16
	e.chal = make([]byte, n)
	e.cfg.fillRandom(e.chal)
	e.chalID++
	e.authPending, e.authTries = true, 1
	e.authDeadline = now.Add(e.cfg.restart)
	e.sendChallengeAgain()
}

func (e *engine) sendChallengeAgain() {
	d := append([]byte{byte(len(e.chal))}, e.chal...)
	d = append(d, "gamebond"...)
	e.send(ProtoCHAP, Control{Code: 1, ID: e.chalID, Data: d}.marshal())
}

func (e *engine) authSucceeded(now time.Time) {
	e.authPending, e.authDone = false, true
	e.startNetwork(now)
}

func (e *engine) recvPAP(now time.Time, body []byte) {
	c, err := parseControl(body)
	if err != nil || e.phase != PhaseAuthenticate {
		return
	}
	if e.cfg.server {
		if c.Code != 1 || len(c.Data) < 1 || e.peerAuth != AuthPAP || e.authDone {
			return
		}
		ul := int(c.Data[0])
		if len(c.Data) < 1+ul+1 {
			return
		}
		user := string(c.Data[1 : 1+ul])
		pl := int(c.Data[1+ul])
		if len(c.Data) < 2+ul+pl {
			return
		}
		pass := string(c.Data[2+ul : 2+ul+pl])
		if sec, ok := e.cfg.secret(user); ok && sec == pass {
			e.peerName = user
			e.send(ProtoPAP, Control{Code: 2, ID: c.ID, Data: []byte{2, 'O', 'K'}}.marshal())
			e.authSucceeded(now)
			return
		}
		e.send(ProtoPAP, Control{Code: 3, ID: c.ID, Data: []byte{6, 'D', 'e', 'n', 'i', 'e', 'd'}}.marshal())
		e.fail("authentication failed")
		return
	}
	switch c.Code {
	case 2:
		if e.authPending && c.ID == e.authID {
			e.authSucceeded(now)
		}
	case 3:
		e.fail("PAP rejected: " + padMsg(c.Data))
	}
}

func padMsg(d []byte) string {
	if len(d) >= 1 && int(d[0]) <= len(d)-1 {
		return string(d[1 : 1+d[0]])
	}
	return string(d)
}

func (e *engine) recvCHAP(now time.Time, body []byte) {
	c, err := parseControl(body)
	if err != nil || e.phase != PhaseAuthenticate {
		return
	}
	if e.cfg.server {
		e.serverCHAPResponse(now, c)
		return
	}
	switch c.Code {
	case 1: // Challenge
		if len(c.Data) < 1 || int(c.Data[0]) > len(c.Data)-1 {
			return
		}
		val := c.Data[1 : 1+int(c.Data[0])]
		name := string(c.Data[1+int(c.Data[0]):])
		e.peerName = name
		var resp []byte
		switch e.peerAuth {
		case AuthCHAP:
			resp = chapMD5Response(c.ID, e.cfg.password, val)
		case AuthMSCHAPv2:
			if len(val) != 16 {
				return
			}
			peer := make([]byte, 16)
			e.cfg.fillRandom(peer)
			nt := msCHAPv2NTResponse(val, peer, e.cfg.username, e.cfg.password)
			e.peerChallengeOut, e.ntOut, e.authChallengeIn = peer, nt, append([]byte(nil), val...)
			resp = msCHAPv2Value(peer, nt)
		default:
			return
		}
		d := append([]byte{byte(len(resp))}, resp...)
		d = append(d, e.cfg.username...)
		e.send(ProtoCHAP, Control{Code: 2, ID: c.ID, Data: d}.marshal())
		e.authPending = true
	case 3: // Success
		if e.peerAuth == AuthMSCHAPv2 {
			want := msCHAPv2AuthenticatorResponse(e.cfg.password, e.ntOut, e.peerChallengeOut, e.authChallengeIn, e.cfg.username)
			if len(c.Data) < len(want) || string(c.Data[:len(want)]) != want {
				e.fail("MS-CHAPv2 server failed mutual authentication")
				return
			}
		}
		e.authSucceeded(now)
	case 4:
		e.fail("CHAP rejected: " + string(c.Data))
	}
}

func (e *engine) serverCHAPResponse(now time.Time, c Control) {
	if c.Code != 2 || c.ID != e.chalID || e.authDone || len(c.Data) < 1 || int(c.Data[0]) > len(c.Data)-1 {
		return
	}
	n := int(c.Data[0])
	val := c.Data[1 : 1+n]
	user := string(c.Data[1+n:])
	sec, ok := e.cfg.secret(user)
	if ok {
		switch e.peerAuth {
		case AuthCHAP:
			ok = equalBytes(val, chapMD5Response(c.ID, sec, e.chal))
		case AuthMSCHAPv2:
			ok = false
			if len(val) == 49 {
				nt := msCHAPv2NTResponse(e.chal, val[:16], user, sec)
				if ok = equalBytes(nt, val[24:48]); ok {
					msg := msCHAPv2AuthenticatorResponse(sec, nt, val[:16], e.chal, user)
					e.peerName = user
					e.send(ProtoCHAP, Control{Code: 3, ID: c.ID, Data: []byte(msg + " M=OK")}.marshal())
					e.authSucceeded(now)
					return
				}
			}
		}
	}
	if ok {
		e.peerName = user
		e.send(ProtoCHAP, Control{Code: 3, ID: c.ID, Data: []byte("OK")}.marshal())
		e.authSucceeded(now)
		return
	}
	e.send(ProtoCHAP, Control{Code: 4, ID: c.ID, Data: []byte("Denied")}.marshal())
	e.fail("authentication failed")
}

// ---- network phase ----------------------------------------------------------

func (e *engine) startNetwork(now time.Time) {
	e.phase = PhaseNetwork
	if e.cfg.ipv4 {
		e.ip4.start(now)
	}
	if e.cfg.ipv6 {
		e.ip6.start(now)
	}
}

func (e *engine) maybeChanged() {
	if e.onState != nil {
		e.onState()
	}
}

func (e *engine) ncpOpened(time.Time) { e.maybeChanged() }

func addrOpt(t byte, a netip.Addr) Option {
	var v [4]byte // 0.0.0.0 asks the peer to assign one
	if a.Is4() {
		v = a.As4()
	}
	return Option{t, v[:]}
}

func (e *engine) ipcpBuild() []Option {
	var o []Option
	if e.cfg.server {
		o = append(o, addrOpt(3, e.cfg.assignLocal))
		return o
	}
	if !e.ipRej[3] {
		o = append(o, addrOpt(3, e.localIP))
	}
	if e.cfg.wantDNS {
		for i, t := range []byte{129, 131} {
			if !e.ipRej[t] {
				o = append(o, addrOpt(t, e.dnsWanted[i]))
			}
		}
	}
	return o
}

func (e *engine) ipcpNak(opts []Option) {
	for _, o := range opts {
		if len(o.Value) != 4 {
			continue
		}
		a := netip.AddrFrom4([4]byte(o.Value))
		switch o.Type {
		case 3:
			e.localIP = a
		case 129:
			e.dnsWanted[0] = a
		case 131:
			e.dnsWanted[1] = a
		}
	}
}

func (e *engine) ipcpCheck(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		if o.Type != 3 && o.Type != 129 && o.Type != 131 || len(o.Value) != 4 {
			rej = append(rej, o)
			continue
		}
		a := netip.AddrFrom4([4]byte(o.Value))
		if !e.cfg.server {
			if o.Type == 3 {
				e.lease.Peer = a
				ack = append(ack, o)
			} else {
				rej = append(rej, o)
			}
			continue
		}
		switch o.Type {
		case 3:
			if a != e.cfg.assignPeer {
				nak = append(nak, addrOpt(3, e.cfg.assignPeer))
				continue
			}
		case 129, 131:
			i := int(o.Type-129) / 2
			if i >= len(e.cfg.dns) {
				rej = append(rej, o)
				continue
			}
			if a != e.cfg.dns[i] {
				nak = append(nak, addrOpt(o.Type, e.cfg.dns[i]))
				continue
			}
		}
		ack = append(ack, o)
	}
	return
}

func (e *engine) ip6Build() []Option {
	if e.lease.LocalIID == ([8]byte{}) {
		e.cfg.fillRandom(e.lease.LocalIID[:])
		e.lease.LocalIID[0] &^= 0x02 // locally generated identifiers are not universally unique
		if e.lease.LocalIID == ([8]byte{}) {
			e.lease.LocalIID[7] = 1
		}
	}
	return []Option{{1, append([]byte(nil), e.lease.LocalIID[:]...)}}
}

func (e *engine) ip6Nak(opts []Option) {
	for _, o := range opts {
		if o.Type == 1 && len(o.Value) == 8 && !isZero(o.Value) {
			copy(e.lease.LocalIID[:], o.Value)
		}
	}
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func (e *engine) ip6Check(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		if o.Type != 1 || len(o.Value) != 8 {
			rej = append(rej, o)
			continue
		}
		if isZero(o.Value) || equalBytes(o.Value, e.lease.LocalIID[:]) {
			alt := make([]byte, 8)
			e.cfg.fillRandom(alt)
			alt[0] &^= 0x02
			if isZero(alt) || equalBytes(alt, e.lease.LocalIID[:]) {
				alt[7] ^= 1
			}
			nak = append(nak, Option{1, alt})
			continue
		}
		copy(e.lease.PeerIID[:], o.Value)
		ack = append(ack, o)
	}
	return
}

// Finalise lease fields once an NCP's request has been acknowledged.
func (e *engine) commitLease() {
	if e.ip4.isOpen() {
		e.lease.Local = e.localIP
		if e.cfg.server {
			e.lease.Local, e.lease.Peer = e.cfg.assignLocal, e.cfg.assignPeer
		}
		e.lease.DNS = nil
		for _, d := range e.dnsWanted {
			if d.IsValid() && !d.IsUnspecified() {
				e.lease.DNS = append(e.lease.DNS, d)
			}
		}
	}
}

// ---- generic option-negotiation automaton -----------------------------------

type ncpState int

const (
	ncpClosed ncpState = iota
	ncpReqSent
	ncpOpened
)

type ncp struct {
	e     *engine
	proto uint16
	name  string

	state     ncpState
	ourAcked  bool
	peerAcked bool
	id        byte
	sentOpts  []Option
	tries     int
	naks      int
	deadline  time.Time

	build  func() []Option
	onNak  func([]Option)
	check  func([]Option) (ack, nak, rej []Option)
	opened func(time.Time)
}

func (n *ncp) isOpen() bool { return n.state == ncpOpened }
func (n *ncp) nextID() byte { n.id++; return n.id }

func (n *ncp) start(now time.Time) {
	n.state, n.ourAcked, n.peerAcked, n.tries, n.naks = ncpReqSent, false, false, 0, 0
	n.sendReq(now)
}

func (n *ncp) sendReq(now time.Time) {
	n.sentOpts = n.build()
	n.tries++
	n.deadline = now.Add(n.e.cfg.restart)
	n.e.send(n.proto, Control{Code: CodeConfReq, ID: n.nextID(), Data: marshalOptions(n.sentOpts)}.marshal())
}

func (n *ncp) tick(now time.Time) {
	if n.state != ncpReqSent || n.ourAcked || now.Before(n.deadline) {
		return
	}
	if n.tries >= n.e.cfg.maxConfig {
		n.e.fail(n.name + " negotiation timed out")
		return
	}
	n.sendReq(now)
}

func (n *ncp) checkOpen(now time.Time) {
	if n.ourAcked && n.peerAcked && n.state != ncpOpened {
		n.state = ncpOpened
		if n.proto == ProtoLCP {
			n.opened(now)
			return
		}
		n.e.commitLease()
		n.opened(now)
	}
}

func (n *ncp) receive(now time.Time, body []byte) {
	c, err := parseControl(body)
	if err != nil {
		return
	}
	switch c.Code {
	case CodeConfReq:
		opts, err := parseOptions(c.Data)
		if err != nil {
			return
		}
		if n.state == ncpOpened { // peer restarted negotiation
			n.state, n.ourAcked = ncpReqSent, false
			n.sendReq(now)
		}
		ack, nak, rej := n.check(opts)
		switch {
		case len(rej) > 0:
			n.peerAcked = false
			n.e.send(n.proto, Control{Code: CodeConfRej, ID: c.ID, Data: marshalOptions(rej)}.marshal())
		case len(nak) > 0:
			n.peerAcked = false
			n.e.send(n.proto, Control{Code: CodeConfNak, ID: c.ID, Data: marshalOptions(nak)}.marshal())
		default:
			n.peerAcked = true
			n.e.send(n.proto, Control{Code: CodeConfAck, ID: c.ID, Data: marshalOptions(ack)}.marshal())
			n.checkOpen(now)
		}
	case CodeConfAck:
		if c.ID != n.id || !equalBytes(c.Data, marshalOptions(n.sentOpts)) {
			return
		}
		n.ourAcked = true
		n.checkOpen(now)
	case CodeConfNak, CodeConfRej:
		if c.ID != n.id {
			return
		}
		opts, err := parseOptions(c.Data)
		if err != nil {
			return
		}
		n.naks++
		if n.naks > 8 {
			n.e.fail(fmt.Sprintf("%s: peer will not agree to options", n.name))
			return
		}
		if c.Code == CodeConfNak {
			n.onNak(opts)
		} else {
			n.rejected(opts)
		}
		n.tries = 0
		n.sendReq(now)
	case CodeTermReq:
		n.e.send(n.proto, Control{Code: CodeTermAck, ID: c.ID}.marshal())
		n.state = ncpClosed
		n.e.maybeChanged()
	}
}

func (n *ncp) rejected(opts []Option) {
	e := n.e
	for _, o := range opts {
		switch n.proto {
		case ProtoIPCP:
			e.ipRej[o.Type] = true
			if o.Type == 3 && !e.cfg.server {
				e.fail("peer rejected IPCP IP-Address option")
			}
		case ProtoLCP:
			if o.Type == 5 || o.Type == 3 && e.cfg.server {
				e.fail("peer rejected required LCP option")
			}
			if o.Type == 1 {
				e.mru = 1500
			}
		case ProtoIPv6CP:
			e.v6Rej = true
		}
	}
}
