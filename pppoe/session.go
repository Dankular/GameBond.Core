package pppoe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// FrameIO is raw Ethernet frame access. Read returns (nil, nil) on timeout and
// must return a buffer the caller may keep. Write must be safe for concurrent
// use.
type FrameIO interface {
	MAC() [6]byte
	Read(timeout time.Duration) ([]byte, error)
	Write(frame []byte) error
	Close() error
}

// State is the client's connection state.
type State int

const (
	StateIdle State = iota
	StateDiscovering
	StateNegotiating
	StateUp
	StateBackoff
	StateStopped
)

func (s State) String() string {
	return [...]string{"idle", "discovering", "negotiating", "up", "backoff", "stopped"}[s]
}

// Event is a state change notification.
type Event struct {
	State  State
	Lease  Lease
	Reason string
	At     time.Time
}

// Config configures a PPPoE client.
type Config struct {
	IO FrameIO

	Username, Password string
	Auth               AuthMethod // accepted methods; 0 means any

	ServiceName string // empty accepts any
	ACName      string // empty accepts any
	VLAN        uint16 // 0 untagged

	// MTU is the PPP MTU/MRU. 0 means 1492 (1500 minus PPPoE and PPP headers).
	// A larger value requests RFC 4638 and needs a link that carries it.
	MTU int

	IPv6    bool
	NoIPv4  bool
	NoDNS   bool
	Persist bool // keep reconnecting after the first session ends (Run does this regardless; kept for clarity)

	EchoInterval    time.Duration // default 10s
	EchoFailures    int           // default 4 missed intervals
	RestartInterval time.Duration // LCP/NCP/auth retransmit, default 3s
	DiscoveryWait   time.Duration // first PADI wait, doubles to 8x, default 1s
	DiscoveryTries  int           // per session attempt, default 6
	BackoffMin      time.Duration // default 1s
	BackoffMax      time.Duration // default 60s

	Log func(format string, args ...any)
	// Random fills b with random bytes (default crypto/rand); tests may set it.
	Random func(b []byte)
}

// ErrNotUp is returned when no session is established.
var ErrNotUp = errors.New("pppoe: session not up")

// ErrTooBig is returned when a packet exceeds the negotiated MTU.
var ErrTooBig = errors.New("pppoe: packet exceeds session MTU")

type sessInfo struct {
	ac    [6]byte
	sid   uint16
	vlan  uint16
	mtu   int
	v4    bool
	v6    bool
	local [6]byte
}

// Client is a PPPoE client for one line.
type Client struct {
	cfg Config

	mu      sync.Mutex
	state   State
	lease   Lease
	reason  string
	events  chan Event
	rx      chan []byte
	info    atomic.Pointer[sessInfo]
	upCh    chan struct{} // closed while up, replaced on each down
	attempt atomic.Int64
}

// NewClient validates cfg and returns a client; call Run to start it.
func NewClient(cfg Config) (*Client, error) {
	if cfg.IO == nil {
		return nil, errors.New("pppoe: FrameIO is required")
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1492
	}
	if cfg.MTU < 576 || cfg.MTU > 65000 {
		return nil, fmt.Errorf("pppoe: MTU %d out of range", cfg.MTU)
	}
	if cfg.NoIPv4 && !cfg.IPv6 {
		return nil, errors.New("pppoe: IPv4 disabled and IPv6 not enabled")
	}
	if cfg.EchoInterval == 0 {
		cfg.EchoInterval = 10 * time.Second
	}
	if cfg.DiscoveryWait == 0 {
		cfg.DiscoveryWait = time.Second
	}
	if cfg.DiscoveryTries == 0 {
		cfg.DiscoveryTries = 6
	}
	if cfg.BackoffMin == 0 {
		cfg.BackoffMin = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = time.Minute
	}
	if cfg.Random == nil {
		cfg.Random = func(b []byte) { _, _ = rand.Read(b) }
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	return &Client{cfg: cfg, events: make(chan Event, 32), rx: make(chan []byte, 1024), upCh: make(chan struct{})}, nil
}

// Events delivers state changes; slow readers lose events, never block the client.
func (c *Client) Events() <-chan Event { return c.events }

// State returns the current state and, when up, the lease.
func (c *Client) State() (State, Lease) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.lease
}

// Attempts returns how many sessions have been started.
func (c *Client) Attempts() int64 { return c.attempt.Load() }

func (c *Client) setState(s State, l Lease, reason string) {
	c.mu.Lock()
	changed := c.state != s || c.lease.IPv4 != l.IPv4 || c.lease.IPv6 != l.IPv6
	c.state, c.lease, c.reason = s, l, reason
	if s == StateUp && changed {
		select {
		case <-c.upCh:
		default:
			close(c.upCh)
		}
	}
	if s != StateUp {
		select {
		case <-c.upCh:
			c.upCh = make(chan struct{})
		default:
		}
	}
	c.mu.Unlock()
	if changed {
		select {
		case c.events <- Event{State: s, Lease: l, Reason: reason, At: time.Now()}:
		default:
		}
	}
}

// WaitUp blocks until a session is up.
func (c *Client) WaitUp(ctx context.Context) (Lease, error) {
	for {
		c.mu.Lock()
		s, l, ch := c.state, c.lease, c.upCh
		c.mu.Unlock()
		if s == StateUp {
			return l, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return Lease{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ReadPacket returns the next IP packet received over the session.
func (c *Client) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case p := <-c.rx:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// WritePacket sends one IP packet.
func (c *Client) WritePacket(pkt []byte) error {
	si := c.info.Load()
	if si == nil || len(pkt) == 0 {
		return ErrNotUp
	}
	if len(pkt) > si.mtu {
		return ErrTooBig
	}
	proto := uint16(ProtoIP)
	switch pkt[0] >> 4 {
	case 4:
		if !si.v4 {
			return ErrNotUp
		}
	case 6:
		if !si.v6 {
			return ErrNotUp
		}
		proto = ProtoIPv6
	default:
		return errors.New("pppoe: not an IP packet")
	}
	return c.cfg.IO.Write(Frame{Dst: si.ac, Src: si.local, EtherType: EtherSession, VLAN: si.vlan, SessionID: si.sid, Payload: pppFrame(proto, pkt)}.Marshal())
}

// Run connects, keeps the session up and reconnects with backoff until ctx is
// cancelled. It sends PADT on shutdown.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.cfg.BackoffMin
	for ctx.Err() == nil {
		c.attempt.Add(1)
		start := time.Now()
		reason := c.session(ctx)
		c.info.Store(nil)
		if ctx.Err() != nil {
			break
		}
		if time.Since(start) > 30*time.Second { // a session that lived was not a flap
			backoff = c.cfg.BackoffMin
		}
		c.cfg.Log("pppoe: session ended (%s); retry in %s", reason, backoff)
		c.setState(StateBackoff, Lease{}, reason)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
		}
		backoff = min(backoff*2, c.cfg.BackoffMax)
	}
	c.setState(StateStopped, Lease{}, "stopped")
	return ctx.Err()
}

func (c *Client) vlanOK(f Frame) bool { return f.VLAN == c.cfg.VLAN }

// readFrame reads until a PPPoE frame for us arrives or the timeout passes.
func (c *Client) readFrame(timeout time.Duration) (Frame, bool, error) {
	deadline := time.Now().Add(timeout)
	me := c.cfg.IO.MAC()
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return Frame{}, false, nil
		}
		raw, err := c.cfg.IO.Read(left)
		if err != nil {
			return Frame{}, false, err
		}
		if raw == nil {
			return Frame{}, false, nil
		}
		f, err := ParseFrame(raw)
		if err != nil || !c.vlanOK(f) {
			continue
		}
		if f.Dst != me && f.Dst != Broadcast {
			continue
		}
		return f, true, nil
	}
}

type acInfo struct {
	mac     [6]byte
	sid     uint16
	cookie  []byte
	relay   []byte
	service []byte
	mtu     int
}

func (c *Client) sendDisc(dst [6]byte, code byte, sid uint16, tags []Tag) error {
	return c.cfg.IO.Write(Frame{Dst: dst, Src: c.cfg.IO.MAC(), EtherType: EtherDiscovery, VLAN: c.cfg.VLAN, Code: code, SessionID: sid, Payload: MarshalTags(tags)}.Marshal())
}

func (c *Client) discover(ctx context.Context) (acInfo, error) {
	var uniq [8]byte
	wait := c.cfg.DiscoveryWait
	for try := 0; try < c.cfg.DiscoveryTries; try++ {
		if ctx.Err() != nil {
			return acInfo{}, ctx.Err()
		}
		c.cfg.Random(uniq[:])
		tags := []Tag{{TagServiceName, []byte(c.cfg.ServiceName)}, {TagHostUniq, uniq[:]}}
		if c.cfg.MTU > 1492 {
			tags = append(tags, Tag{TagPPPMaxPayload, []byte{byte(c.cfg.MTU >> 8), byte(c.cfg.MTU)}})
		}
		if err := c.sendDisc(Broadcast, CodePADI, 0, tags); err != nil {
			return acInfo{}, err
		}
		ac, ok, err := c.awaitPADO(ctx, uniq[:], wait)
		if err != nil {
			return acInfo{}, err
		}
		if ok {
			if got, err := c.requestSession(ctx, ac, uniq[:]); err == nil {
				return got, nil
			} else if errors.Is(err, errPermanent) {
				return acInfo{}, err
			}
		}
		wait = min(wait*2, 8*c.cfg.DiscoveryWait)
	}
	return acInfo{}, errors.New("no PPPoE access concentrator answered")
}

var errPermanent = errors.New("pppoe: concentrator refused")

func tagErr(tags []Tag) error {
	for _, t := range tags {
		switch t.Type {
		case TagServiceNameErr, TagACSystemErr, TagGenericErr:
			return fmt.Errorf("%w: %s", errPermanent, string(t.Value))
		}
	}
	return nil
}

func (c *Client) awaitPADO(ctx context.Context, uniq []byte, wait time.Duration) (acInfo, bool, error) {
	deadline := time.Now().Add(wait)
	for ctx.Err() == nil {
		f, ok, err := c.readFrame(time.Until(deadline))
		if err != nil {
			return acInfo{}, false, err
		}
		if !ok {
			return acInfo{}, false, nil
		}
		if f.EtherType != EtherDiscovery || f.Code != CodePADO {
			continue
		}
		tags, err := ParseTags(f.Payload)
		if err != nil {
			continue
		}
		if hu, _ := findTag(tags, TagHostUniq); !bytes.Equal(hu, uniq) {
			continue
		}
		if tagErr(tags) != nil {
			continue
		}
		if name, ok := findTag(tags, TagACName); c.cfg.ACName != "" && (!ok || string(name) != c.cfg.ACName) {
			continue
		}
		ac := acInfo{mac: f.Src, mtu: 1492}
		ac.cookie, _ = findTag(tags, TagACCookie)
		ac.relay, _ = findTag(tags, TagRelaySessionID)
		var haveSvc bool
		for _, t := range tags {
			if t.Type != TagServiceName {
				continue
			}
			if c.cfg.ServiceName == "" || string(t.Value) == c.cfg.ServiceName || len(t.Value) == 0 && c.cfg.ServiceName == "" {
				ac.service, haveSvc = t.Value, true
				break
			}
		}
		if c.cfg.ServiceName != "" && !haveSvc {
			continue
		}
		if mp, ok := findTag(tags, TagPPPMaxPayload); ok && len(mp) == 2 && c.cfg.MTU > 1492 {
			if v := int(mp[0])<<8 | int(mp[1]); v >= 1492 && v <= c.cfg.MTU {
				ac.mtu = v
			}
		}
		return ac, true, ctx.Err()
	}
	return acInfo{}, false, ctx.Err()
}

func (c *Client) requestSession(ctx context.Context, ac acInfo, uniq []byte) (acInfo, error) {
	wait := c.cfg.DiscoveryWait
	for try := 0; try < 3; try++ {
		tags := []Tag{{TagServiceName, ac.service}, {TagHostUniq, uniq}}
		if len(ac.cookie) > 0 {
			tags = append(tags, Tag{TagACCookie, ac.cookie})
		}
		if len(ac.relay) > 0 {
			tags = append(tags, Tag{TagRelaySessionID, ac.relay})
		}
		if ac.mtu > 1492 {
			tags = append(tags, Tag{TagPPPMaxPayload, []byte{byte(ac.mtu >> 8), byte(ac.mtu)}})
		}
		if err := c.sendDisc(ac.mac, CodePADR, 0, tags); err != nil {
			return acInfo{}, err
		}
		deadline := time.Now().Add(wait)
		for ctx.Err() == nil {
			f, ok, err := c.readFrame(time.Until(deadline))
			if err != nil {
				return acInfo{}, err
			}
			if !ok {
				break
			}
			if f.EtherType != EtherDiscovery || f.Code != CodePADS || f.Src != ac.mac {
				continue
			}
			rt, err := ParseTags(f.Payload)
			if err != nil {
				continue
			}
			if hu, _ := findTag(rt, TagHostUniq); !bytes.Equal(hu, uniq) {
				continue
			}
			if err := tagErr(rt); err != nil {
				return acInfo{}, err
			}
			if f.SessionID == 0 {
				return acInfo{}, fmt.Errorf("%w: PADS with session id 0", errPermanent)
			}
			ac.sid = f.SessionID
			ac.mtu = 1492
			if mp, ok := findTag(rt, TagPPPMaxPayload); ok && len(mp) == 2 && c.cfg.MTU > 1492 {
				if v := int(mp[0])<<8 | int(mp[1]); v >= 1492 && v <= c.cfg.MTU {
					ac.mtu = v
				}
			}
			return ac, nil
		}
	}
	return acInfo{}, errors.New("no PADS")
}

// session runs one discovery + PPP lifetime and returns why it ended.
func (c *Client) session(ctx context.Context) string {
	c.setState(StateDiscovering, Lease{}, "")
	ac, err := c.discover(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "stopped"
		}
		return "discovery: " + err.Error()
	}
	c.setState(StateNegotiating, Lease{}, "")
	me := c.cfg.IO.MAC()
	mtu := min(ac.mtu, c.cfg.MTU)
	send := func(proto uint16, payload []byte) {
		_ = c.cfg.IO.Write(Frame{Dst: ac.mac, Src: me, EtherType: EtherSession, VLAN: c.cfg.VLAN, SessionID: ac.sid, Payload: pppFrame(proto, payload)}.Marshal())
	}
	e := newEngine(engineConfig{
		username: c.cfg.Username, password: c.cfg.Password, auth: c.cfg.Auth,
		mru: mtu, maxMRU: mtu, echoEvery: c.cfg.EchoInterval, echoFails: c.cfg.EchoFailures,
		restart: c.cfg.RestartInterval, wantDNS: !c.cfg.NoDNS, ipv4: !c.cfg.NoIPv4, ipv6: c.cfg.IPv6,
		fillRandom: c.cfg.Random,
	}, send)
	var down string
	e.onDown = func(r string) { down = r }
	e.onPkt = func(proto uint16, pkt []byte) {
		select {
		case c.rx <- pkt:
		default: // receiver too slow: drop like a congested NIC would
		}
	}
	e.onState = func() {
		if e.Up() {
			l := e.Lease()
			c.info.Store(&sessInfo{ac: ac.mac, sid: ac.sid, vlan: c.cfg.VLAN, mtu: l.MTU, v4: l.IPv4, v6: l.IPv6, local: me})
			c.setState(StateUp, l, "")
		} else if e.phase == PhaseNetwork {
			c.info.Store(nil)
			c.setState(StateNegotiating, Lease{}, "network protocol closed")
		}
	}
	defer func() {
		_ = c.sendDisc(ac.mac, CodePADT, ac.sid, nil)
	}()
	e.Start(time.Now())
	for e.phase != PhaseDead {
		if ctx.Err() != nil {
			e.Close(time.Now())
			return "stopped"
		}
		f, ok, err := c.readFrame(20 * time.Millisecond)
		if err != nil {
			return "io: " + err.Error()
		}
		now := time.Now()
		if ok && f.SessionID == ac.sid && f.Src == ac.mac {
			switch {
			case f.EtherType == EtherDiscovery && f.Code == CodePADT:
				return "PADT from concentrator"
			case f.EtherType == EtherSession && f.Code == CodeSession:
				if proto, body, err := parsePPP(f.Payload); err == nil {
					e.Receive(now, proto, body)
				}
			}
		}
		e.Tick(now)
	}
	return down
}
