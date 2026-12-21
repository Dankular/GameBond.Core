package pppoe

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// ServerConfig configures a PPPoE access concentrator (the LAN-side counterpart
// of the client, for devices that dial in to the router).
type ServerConfig struct {
	IO           FrameIO
	ACName       string
	ServiceNames []string // empty accepts any requested service name
	VLAN         uint16
	MTU          int // default 1492

	Auth   AuthMethod // offered methods in preference MS-CHAPv2, CHAP, PAP; 0 means CHAP|PAP
	Secret func(user string) (password string, ok bool)

	Local netip.Addr   // address of the concentrator end
	Pool  []netip.Addr // addresses handed to clients, one per session
	DNS   []netip.Addr // up to two, offered through IPCP

	IPv6 bool

	EchoInterval    time.Duration
	EchoFailures    int
	RestartInterval time.Duration
	MaxSessions     int // default 256

	// OnPacket receives each IP packet a client sends; OnSession and OnClose
	// bracket a session's life. All run on the server goroutine: do not block.
	OnPacket  func(s *ServerSession, pkt []byte)
	OnSession func(s *ServerSession)
	OnClose   func(s *ServerSession, reason string)

	Random func(b []byte)
}

// ServerSession is one connected client.
type ServerSession struct {
	ID       uint16
	Peer     [6]byte
	Username string
	Lease    Lease

	srv *Server
	eng *engine
	ip  netip.Addr

	v4, v6 atomic.Bool
	mtu    atomic.Int64
}

// Server is a PPPoE access concentrator.
type Server struct {
	cfg ServerConfig

	mu       sync.Mutex
	sessions map[uint16]*ServerSession
	nextSID  uint16
	used     map[netip.Addr]bool
	cookies  map[[6]byte][]byte
}

// NewServer validates cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.IO == nil || cfg.Secret == nil {
		return nil, errors.New("pppoe: server needs FrameIO and Secret")
	}
	if !cfg.Local.Is4() || len(cfg.Pool) == 0 {
		return nil, errors.New("pppoe: server needs a local IPv4 address and an address pool")
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1492
	}
	if cfg.Auth == 0 {
		cfg.Auth = AuthCHAP | AuthPAP
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 256
	}
	if cfg.Random == nil {
		cfg.Random = func(b []byte) { _, _ = randRead(b) }
	}
	if cfg.ACName == "" {
		cfg.ACName = "gamebond"
	}
	return &Server{cfg: cfg, sessions: map[uint16]*ServerSession{}, used: map[netip.Addr]bool{}, cookies: map[[6]byte][]byte{}}, nil
}

// Sessions returns a snapshot of the connected sessions.
func (s *Server) Sessions() []*ServerSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*ServerSession, 0, len(s.sessions))
	for _, v := range s.sessions {
		out = append(out, v)
	}
	return out
}

// Send transmits an IP packet to the session's client.
// It takes no lock, so it is safe to call from OnPacket.
func (ss *ServerSession) Send(pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("pppoe: empty packet")
	}
	if len(pkt) > int(ss.mtu.Load()) {
		return ErrTooBig
	}
	proto := uint16(ProtoIP)
	switch pkt[0] >> 4 {
	case 4:
		if !ss.v4.Load() {
			return ErrNotUp
		}
	case 6:
		if !ss.v6.Load() {
			return ErrNotUp
		}
		proto = ProtoIPv6
	default:
		return errors.New("pppoe: not an IP packet")
	}
	s := ss.srv
	return s.cfg.IO.Write(Frame{Dst: ss.Peer, Src: s.cfg.IO.MAC(), EtherType: EtherSession, VLAN: s.cfg.VLAN, SessionID: ss.ID, Payload: pppFrame(proto, pkt)}.Marshal())
}

// Kick ends the session with a PADT.
func (ss *ServerSession) Kick() {
	ss.srv.mu.Lock()
	defer ss.srv.mu.Unlock()
	ss.eng.Close(time.Now())
	ss.srv.sendDisc(ss.Peer, CodePADT, ss.ID, nil)
	ss.srv.dropLocked(ss, "kicked")
}

func (s *Server) vlanOK(f Frame) bool { return f.VLAN == s.cfg.VLAN }

func (s *Server) sendDisc(dst [6]byte, code byte, sid uint16, tags []Tag) {
	_ = s.cfg.IO.Write(Frame{Dst: dst, Src: s.cfg.IO.MAC(), EtherType: EtherDiscovery, VLAN: s.cfg.VLAN, Code: code, SessionID: sid, Payload: MarshalTags(tags)}.Marshal())
}

func (s *Server) serviceOK(tags []Tag) ([]byte, bool) {
	var want []byte
	have := false
	for _, t := range tags {
		if t.Type == TagServiceName {
			want, have = t.Value, true
			break
		}
	}
	if !have || len(want) == 0 || len(s.cfg.ServiceNames) == 0 {
		return want, true
	}
	for _, n := range s.cfg.ServiceNames {
		if n == string(want) {
			return want, true
		}
	}
	return want, false
}

// Run serves until ctx is cancelled, then terminates all sessions.
func (s *Server) Run(ctx context.Context) error {
	me := s.cfg.IO.MAC()
	for ctx.Err() == nil {
		raw, err := s.cfg.IO.Read(20 * time.Millisecond)
		if err != nil {
			return err
		}
		now := time.Now()
		if raw != nil {
			if f, err := ParseFrame(raw); err == nil && s.vlanOK(f) && (f.Dst == me || f.Dst == Broadcast) {
				s.handle(now, f)
			}
		}
		s.tick(now)
	}
	s.mu.Lock()
	for _, ss := range s.sessions {
		ss.eng.Close(time.Now())
		s.sendDisc(ss.Peer, CodePADT, ss.ID, nil)
	}
	s.mu.Unlock()
	return ctx.Err()
}

func (s *Server) tick(now time.Time) {
	s.mu.Lock()
	var dead []*ServerSession
	for _, ss := range s.sessions {
		ss.eng.Tick(now)
		if ss.eng.phase == PhaseDead {
			dead = append(dead, ss)
		}
	}
	for _, ss := range dead {
		s.sendDisc(ss.Peer, CodePADT, ss.ID, nil)
		s.dropLocked(ss, ss.eng.failed)
	}
	s.mu.Unlock()
}

func (s *Server) dropLocked(ss *ServerSession, reason string) {
	if _, ok := s.sessions[ss.ID]; !ok {
		return
	}
	delete(s.sessions, ss.ID)
	delete(s.used, ss.ip)
	if s.cfg.OnClose != nil {
		s.cfg.OnClose(ss, reason)
	}
}

func (s *Server) handle(now time.Time, f Frame) {
	if f.EtherType == EtherDiscovery {
		s.handleDiscovery(now, f)
		return
	}
	s.mu.Lock()
	ss := s.sessions[f.SessionID]
	if ss == nil || ss.Peer != f.Src {
		s.mu.Unlock()
		return
	}
	if proto, body, err := parsePPP(f.Payload); err == nil {
		ss.eng.Receive(now, proto, body)
		if ss.eng.phase == PhaseDead {
			s.sendDisc(ss.Peer, CodePADT, ss.ID, nil)
			s.dropLocked(ss, ss.eng.failed)
		}
	}
	s.mu.Unlock()
}

func (s *Server) cookieFor(mac [6]byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cookies[mac]
	if !ok {
		c = make([]byte, 8)
		s.cfg.Random(c)
		if len(s.cookies) > 4096 {
			s.cookies = map[[6]byte][]byte{}
		}
		s.cookies[mac] = c
	}
	return c
}

func (s *Server) handleDiscovery(now time.Time, f Frame) {
	tags, err := ParseTags(f.Payload)
	if err != nil {
		return
	}
	switch f.Code {
	case CodePADI:
		svc, ok := s.serviceOK(tags)
		reply := []Tag{}
		if !ok {
			reply = append(reply, Tag{TagServiceNameErr, svc})
		} else {
			reply = append(reply, Tag{TagACName, []byte(s.cfg.ACName)}, Tag{TagServiceName, svc})
			reply = append(reply, Tag{TagACCookie, s.cookieFor(f.Src)})
		}
		if hu, ok := findTag(tags, TagHostUniq); ok {
			reply = append(reply, Tag{TagHostUniq, hu})
		}
		if rs, ok := findTag(tags, TagRelaySessionID); ok {
			reply = append(reply, Tag{TagRelaySessionID, rs})
		}
		if mp, ok := findTag(tags, TagPPPMaxPayload); ok && len(mp) == 2 && s.cfg.MTU > 1492 {
			reply = append(reply, Tag{TagPPPMaxPayload, mp})
		}
		s.sendDisc(f.Src, CodePADO, 0, reply)
	case CodePADR:
		if f.Dst != s.cfg.IO.MAC() {
			return
		}
		s.handlePADR(now, f, tags)
	case CodePADT:
		s.mu.Lock()
		if ss := s.sessions[f.SessionID]; ss != nil && ss.Peer == f.Src {
			s.dropLocked(ss, "PADT from client")
		}
		s.mu.Unlock()
	}
}

func (s *Server) handlePADR(now time.Time, f Frame, tags []Tag) {
	hu, _ := findTag(tags, TagHostUniq)
	fail := func(t uint16, msg string) {
		out := []Tag{{t, []byte(msg)}}
		if hu != nil {
			out = append(out, Tag{TagHostUniq, hu})
		}
		s.sendDisc(f.Src, CodePADS, 0, out)
	}
	svc, ok := s.serviceOK(tags)
	if !ok {
		fail(TagServiceNameErr, "unknown service")
		return
	}
	if ck, _ := findTag(tags, TagACCookie); !bytes.Equal(ck, s.cookieFor(f.Src)) {
		fail(TagGenericErr, "bad cookie")
		return
	}
	mtu := 1492
	var mpTag []byte
	if mp, ok := findTag(tags, TagPPPMaxPayload); ok && len(mp) == 2 && s.cfg.MTU > 1492 {
		if v := int(mp[0])<<8 | int(mp[1]); v >= 1492 {
			mtu = min(v, s.cfg.MTU)
			mpTag = []byte{byte(mtu >> 8), byte(mtu)}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.sessions { // a client re-dialling replaces its stale session
		if old.Peer == f.Src {
			s.sendDisc(old.Peer, CodePADT, old.ID, nil)
			s.dropLocked(old, "replaced")
		}
	}
	if len(s.sessions) >= s.cfg.MaxSessions {
		fail(TagACSystemErr, "too many sessions")
		return
	}
	var ip netip.Addr
	for _, a := range s.cfg.Pool {
		if !s.used[a] {
			ip = a
			break
		}
	}
	if !ip.IsValid() {
		fail(TagACSystemErr, "address pool exhausted")
		return
	}
	var sid uint16
	for i := 0; i < 65535; i++ {
		s.nextSID++
		if s.nextSID == 0 {
			s.nextSID = 1
		}
		if _, taken := s.sessions[s.nextSID]; !taken {
			sid = s.nextSID
			break
		}
	}
	ss := &ServerSession{ID: sid, Peer: f.Src, srv: s, ip: ip}
	send := func(proto uint16, payload []byte) {
		_ = s.cfg.IO.Write(Frame{Dst: ss.Peer, Src: s.cfg.IO.MAC(), EtherType: EtherSession, VLAN: s.cfg.VLAN, SessionID: ss.ID, Payload: pppFrame(proto, payload)}.Marshal())
	}
	ss.eng = newEngine(engineConfig{
		server: true, auth: s.cfg.Auth, secret: s.cfg.Secret,
		mru: mtu, maxMRU: mtu, echoEvery: s.cfg.EchoInterval, echoFails: s.cfg.EchoFailures,
		restart: s.cfg.RestartInterval, ipv4: true, ipv6: s.cfg.IPv6,
		assignLocal: s.cfg.Local, assignPeer: ip, dns: s.cfg.DNS, fillRandom: s.cfg.Random,
	}, send)
	ss.eng.onPkt = func(proto uint16, pkt []byte) {
		if s.cfg.OnPacket != nil {
			s.cfg.OnPacket(ss, pkt)
		}
	}
	ss.eng.onState = func() {
		ss.Lease = ss.eng.Lease()
		ss.Username = ss.eng.peerName
		ss.mtu.Store(int64(ss.Lease.MTU))
		ss.v4.Store(ss.Lease.IPv4)
		ss.v6.Store(ss.Lease.IPv6)
	}
	s.sessions[sid] = ss
	s.used[ip] = true
	out := []Tag{{TagServiceName, svc}, {TagACName, []byte(s.cfg.ACName)}}
	if hu != nil {
		out = append(out, Tag{TagHostUniq, hu})
	}
	if mpTag != nil {
		out = append(out, Tag{TagPPPMaxPayload, mpTag})
	}
	s.sendDisc(f.Src, CodePADS, sid, out)
	ss.eng.Start(now)
	if s.cfg.OnSession != nil {
		s.cfg.OnSession(ss)
	}
}
