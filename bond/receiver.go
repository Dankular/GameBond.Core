package bond

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"time"
)

// PathKey identifies a path by local socket index and remote endpoint. A server
// has a single bound socket (Local 0); a client binds one socket per uplink, so
// several paths share one remote endpoint and the index tells them apart.
type PathKey struct {
	Local  int
	Remote netip.AddrPort
}

type Datagram struct {
	Endpoint netip.AddrPort
	Frame    []byte
	// TrafficClass is the inner IPv4 DS field to copy to the outer header for a
	// data-bearing packet (ECN plus DSCP). Control and parity leave it zero.
	TrafficClass byte
	// Local is the index of the socket to send from (0 for a server).
	Local int
	// DirectUDP asks the caller to send over UDP even if the path has fallen
	// back to a stream carrier (recovery probes).
	DirectUDP bool
}
type ReceiveResult struct {
	Send    []Datagram
	Deliver [][]byte
	Repairs []MissingPacket
	// RepairPaths[i] is the path Repairs[i] arrived on (REPAIR_NA goes back there).
	RepairPaths []PathKey
	// Unavailable lists repairs the peer answered with REPAIR_NA.
	Unavailable []MissingPacket
	// Lost lists flow packets the peer's selective acknowledgement shows were
	// dropped on a path: later frames of that path arrived, these did not.
	Lost []MissingPacket
	// Authenticated is true when the datagram proved a live peer on a ready path
	// (the point where Python calls sock.note_authenticated()).
	Authenticated bool
	// ReturnToUDP is true when a UDP CHALLENGE answered a recovery HELLO: the
	// stream carrier should be dropped and UDP used again.
	ReturnToUDP bool
}
type ReceiverStats struct {
	Authenticated, AuthenticationErrors, Malformed, Duplicates, FloorDrops, HandshakeRejected uint64
	// Malformed split by cause, and the last offending frame, so a rising Malformed count can be traced.
	MalformedInnerPacket, MalformedBadEndpoint, MalformedDecode, MalformedUnknownPath, MalformedControl, MalformedFEC uint64
	MalformedLast                                                                                                     string
	// MalformedBy counts every refused datagram by kind (see MalformedKind); MalformedSample keeps the first few of each.
	MalformedBy     [MalformedKinds]uint64
	MalformedSample [MalformedKinds]string
	PayloadPackets, PayloadBytes, WireRX, WireTX, SendErrors                                                          uint64
	ReplayTooOld, ReplayTooFar                                                                                        uint64
	IgnoredWhileRestarting                                                                                            uint64
	OuterECNCE, InnerECNPropagated, InnerECNDropped                                                                   uint64
	ECNCapabilitySent, ECNCapabilityReceived                                                                          uint64
	// Datagrams larger than the session limit, kept apart from Malformed so a limit smaller than the peer's
	// frames is not mistaken for corruption.
	Oversize, OversizeLargest    uint64
	PeerRestarts, PathMigrations uint64
	// StalePathsPruned counts server paths dropped after a long silence (a client NAT rebind leaves the old port behind).
	StalePathsPruned uint64
	// GapFeedback counts feedback frames sent at once because a frame arrived ahead of a missing one.
	GapFeedback uint64
	// Data frames (replicated game traffic) are delivered at first arrival, so a
	// frame with a lower sequence than one already delivered arrives out of order.
	DataReordered, DataReorderedOver5ms, DataReorderedOver20ms uint64
	DataReorderMaxMS                                           float64
	FeedbackReceived, FeedbackRejected, FeedbackDuplicates     uint64
	PolicyDrops                                                uint64
	FECParity, FECRecovered, FECRecoveredRS                    uint64
	ReorderScale, ReorderScaleUDP                              float64
	BFDSent, BFDReceived, BFDUp, BFDDown, PathStalls           uint64
	// LoopStalls counts times this process did not reach the receiver for longer than the BFD detect time; LoopStallMaxMS
	// is the longest. A line is not declared down for silence that this process caused (see noteRun).
	LoopStalls     uint64
	LoopStallMaxMS float64
}
type receivePath struct {
	malformed [MalformedKinds]uint64 // refused datagrams that arrived on this line, by kind
	recoveryTokens                   float64 // bytes of recovery traffic this path may send now
	recoveryAt                       time.Time
	copySeen, copyMissed, copyLate   uint64
	copyLagMS                        float64
	firstWins, lateCopies            uint64
	skewMS, skewMaxMS                float64
	hasCopyLag                       bool
	copyReported                     [3]uint64
	lastCopyReport                   time.Time
	hello                            ClientHandshake
	local                            int
	endpoint                         netip.AddrPort
	ready                            bool
	last                             time.Time
	gapPeak                          time.Duration // longest recent gap between frames (faded by fadedGapPeak)
	gapPeakAt                        time.Time
	stallResume                      time.Time // the packet loop resumed from a stall of its own at this time (see Receiver.noteRun)
	slowPeak                         time.Duration // the same, remembered for minutes: a line that stalls now and then keeps doing so
	slowPeakAt                       time.Time
	lastSequence                     uint64
	txEpoch, rxEpoch                 uint64
	hasEpoch                         bool
	stripeBytes, stripeHighest       uint64
	sack                             sackWindow
	stripeAt                         time.Time
	feedbackDue                      bool
	lastFeedback                     time.Time
	wireRX, wireTX                   uint64
	budget                           *Budget
	pacer                            WirePacer
	policy                           *PathPolicy
	policyRevision                   uint64
	policyConfirmed                  bool
	policySent                       time.Time
	bulkFinish                       float64
	bulkFiltered                     bool
	steerOn                          bool
	steerUntil                       float64
	rtt, jitter                      float64
	hasRTT                           bool
	probeSent, probeAcked, probeLost uint64
	acceptedSequence, acceptedBytes  uint64
	hasFeedback                      bool
	mtu                              *DPLPMTUD
	mtuAcks, mtuSkips                uint64
	ecnLocal, ecnPeer                bool
	shortPeer                        bool // the peer advertised StripedShort support (version exchange)
	versionAsked                     time.Time
	suspect                          bool
	bfd                              bfdState
	peerCopy                         [3]uint64
	lastSupervision, peerSupAt       time.Time
	supNext                          time.Time
	supSig                           uint64
	peerSup                          []supervisedPath
	// parked: the adapter is gone; never polled, never ready.
	parked bool
	fast   *fastPath // fast supervision state shared with the monitor thread; nil until published
}
type pendingProbe struct {
	at   time.Time
	path *receivePath
}

// Receiver implements the GB03 server's authenticated receive half. It does not
// implement transmit congestion control, link quotas, or TUN routing; callers
// must not use it as a production edge server on its own.
type Receiver struct {
	cur                  PathKey // the line the datagram being handled arrived on, to attribute refusals
	role                 string
	version              string        // this side's build id (commit)
	peerVersion          string        // the other side's build id, once it has said
	peerState            string        // the server's announced state ("updating"), client side
	stateFn              func() string // server side: current state to announce
	lastState            string
	loadFn               func() []byte // server side: the host load report to announce
	lastLoad             time.Time
	peerLoad             []byte // the server's last load report, client side
	peerLoadAt           time.Time
	codec                *Codec
	handshake            *ServerHandshake
	provisioning         *GatewayProvisioning
	replay               ReplayWindow
	firsts               [1 << 16]firstArrival
	skewSamples          uint64
	skewPeakMS           float64
	dataHigh             uint64
	dataHighAt           time.Time
	floor                uint64
	paths                map[PathKey]*receivePath
	outages              *OutageJournal
	lastRun              time.Time // the last time the packet loop reached the receiver
	stallResume          time.Time // when the loop last resumed after a stall of its own; silence is measured from here
	lineLog              func(string)
	recovery             map[int]recoveryState
	copies               *CopyLedger[PathKey]
	reorder              *Reorder
	mtu                  int
	stats                ReceiverStats
	origin               time.Time
	initialRate, maxRate float64
	policyEnabled        bool
	probeInterval        time.Duration
	lastProbe            time.Time
	probes               map[[24]byte]pendingProbe
	reorderBase          time.Duration
	// evidenceHold makes TCP wait behind a hole for its twin on the other line, releasing it once every active line has
	// moved past the missing number (see Reorder.PushVia). Off by default.
	evidenceHold bool
	shortStriped bool // advertise StripedShort to the peer and send it once the peer advertises it (always accepted on receive)
	// policySeed (0 = off) starts each path budget at this fraction of its configured policy rate instead of the global
	// initial rate, so the startup ramp is not paced at 1 Mbit/s while TCP probes. Needs accurate policies.
	policySeed           float64
	expected             []PathKey // see expectedCopyPaths
	expectedAt           time.Time
	mtuDiscovery         bool
	labMode              bool
	delayControl         bool
	delayAssertive       bool
	ecnLocal             map[int]bool
	policyRevisionClient uint64
	repairUnavailable    uint64
	fec                  *fecState
	arrived              func(MissingPacket, time.Time) // told of every flow packet's arrival, before reordering
	udpScale             float64                        // >= 1: widens the UDP hole wait while UDP keeps arriving after it
	tuneLateUDP          uint64
	reorderScale         float64   // >= 1: widens the wait while TCP packets keep arriving after it
	tuneAt               time.Time // last scale review
	tuneLate, tuneDeliv  uint64
	fast                 *fastState // fast link supervision (fastbfd.go); nil when off
}

func NewReceiver(codec *Codec, mtu int) (*Receiver, error) {
	if codec == nil || (codec.role != "server" && codec.role != "client") || mtu < Overhead+24 || mtu > 65507 {
		return nil, ErrFrame
	}
	r, _ := NewReorder(DefaultReorderConfig())
	return &Receiver{role: codec.role, codec: codec, handshake: NewServerHandshake(), paths: make(map[PathKey]*receivePath), reorder: r, mtu: mtu, initialRate: 1, maxRate: 100, probes: make(map[[24]byte]pendingProbe), reorderBase: 30 * time.Millisecond, copies: newCopyLedger(), outages: newOutageJournal(), ecnLocal: make(map[int]bool)}, nil
}

// SetECN configures whether a local UDP socket can receive outer ECN and
// propagate it during decapsulation. Configure it before the path handshake
// completes. The capability is advertised per path; peers that do not
// recognize it never receive outer ECT markings from this endpoint.
func (r *Receiver) SetECN(local int, on bool) error {
	if local < 0 {
		return ErrFrame
	}
	for _, p := range r.paths {
		if p.local == local && p.ready {
			return ErrFrame
		}
	}
	if on {
		r.ecnLocal[local] = true
	} else {
		delete(r.ecnLocal, local)
	}
	for _, p := range r.paths {
		if p.local == local {
			p.ecnLocal = on
		}
	}
	return nil
}
func (r *Receiver) SetReorderTimeout(timeout time.Duration) error {
	if len(r.paths) > 0 || timeout < time.Millisecond || timeout > 200*time.Millisecond {
		return ErrFrame
	}
	r.reorderBase = timeout
	r.reorder.config.Timeout = timeout
	return nil
}

// SetLabMode fixes reordering waits at the configured base timeout instead of
// smoothing them in response to the virtual link's measured jitter.
func (r *Receiver) SetLabMode(on bool) {
	r.labMode = on
	if on {
		r.reorder.config.Timeout = r.reorderBase
		r.reorder.config.UDPTimeout = r.reorderBase
	}
}

// SetGatewayProvisioning assigns the topology-owned role sent in subsequent
// authenticated READY responses. Configure it before accepting client paths.
func (r *Receiver) SetGatewayProvisioning(p *GatewayProvisioning) error {
	if r.role != "server" || len(r.paths) != 0 {
		return ErrFrame
	}
	if err := r.handshake.SetProvisioning(p); err != nil {
		return err
	}
	r.provisioning = cloneGatewayProvisioning(p)
	return nil
}

// UpdateGatewayProvisioning applies a newer topology assignment and sends it
// to every ready client path. New handshakes receive the same assignment in
// READY. Revisions must increase monotonically for this session.
func (r *Receiver) UpdateGatewayProvisioning(p *GatewayProvisioning) (ReceiveResult, error) {
	var out ReceiveResult
	if r.role != "server" || p == nil || (r.provisioning != nil && p.Revision <= r.provisioning.Revision) {
		return out, ErrFrame
	}
	encoded, err := encodeGatewayProvisioning(p)
	if err != nil {
		return out, err
	}
	r.provisioning = cloneGatewayProvisioning(p)
	r.handshake.provisioning = encoded
	for _, path := range r.paths {
		if !path.ready {
			continue
		}
		if err := r.write(GatewayProvisioningUpdate, encoded, path.local, path.endpoint, &out); err != nil {
			return out, err
		}
	}
	return out, nil
}

// GatewayProvisioning returns the last validated topology assignment. On the
// client this is populated only after an authenticated READY; on the server it
// is the assignment configured before accepting clients.
func (r *Receiver) GatewayProvisioning() *GatewayProvisioning {
	return cloneGatewayProvisioning(r.provisioning)
}

// SetPathMTUDiscovery enables per-path outbound MTU probing (kinds 14/15).
// It must be set before any path exists.
func (r *Receiver) SetPathMTUDiscovery(on bool) error {
	if len(r.paths) > 0 {
		return ErrFrame
	}
	r.mtuDiscovery = on
	return nil
}
func (r *Receiver) seconds(now time.Time) float64 {
	if r.origin.IsZero() {
		r.origin = now
	}
	return math.Max(0, now.Sub(r.origin).Seconds())
}
func (r *Receiver) Stats() ReceiverStats       { return r.stats }
func (r *Receiver) ReorderStats() ReorderStats { return r.reorder.Stats() }

// ReorderRebasedFlows is how many returning flows the reorder buffer started at their first packet.
func (r *Receiver) ReorderRebasedFlows() uint64 { return r.reorder.RebasedFlows() }
func (r *Receiver) ReadyPaths(now time.Time) int {
	n := 0
	for _, p := range r.paths {
		if p.ready && now.Sub(p.last) < 3*time.Second {
			n++
		}
	}
	return n
}
func (p *receivePath) key() PathKey { return PathKey{p.local, p.endpoint} }
func (r *Receiver) write(kind byte, payload []byte, local int, endpoint netip.AddrPort, out *ReceiveResult) error {
	frame, err := r.codec.Encode(kind, payload)
	if err != nil {
		return err
	}
	out.Send = append(out.Send, Datagram{Endpoint: endpoint, Frame: frame, Local: local})
	return nil
}

// Sent records only actual successful socket writes, including control and
// duplicate datagrams. Queuing a reply is not evidence it reached the socket.
func (r *Receiver) Sent(d Datagram, err error) {
	if err != nil {
		r.stats.SendErrors++
		return
	}
	n := uint64(len(d.Frame) + 28)
	r.stats.WireTX += n
	if p := r.paths[PathKey{d.Local, d.Endpoint}]; p != nil {
		p.wireTX += n
	}
}
func (r *Receiver) newPath(local int, endpoint netip.AddrPort, now time.Time) (*receivePath, error) {
	p, err := r.freshPath(local, endpoint, now)
	if err != nil {
		return nil, err
	}
	p.ecnLocal = r.ecnLocal[local]
	if len(r.paths) >= 8 {
		var oldest *receivePath
		for _, p := range r.paths {
			if oldest == nil || p.last.Before(oldest.last) {
				oldest = p
			}
		}
		delete(r.paths, oldest.key())
	}
	r.paths[p.key()] = p
	return p, nil
}

// Receive processes a datagram that arrived on the server's only socket.
func (r *Receiver) Receive(frame []byte, endpoint netip.AddrPort, now time.Time) (ReceiveResult, error) {
	return r.ReceiveOn(0, frame, endpoint, now)
}

// ReceiveOn processes a datagram that arrived on local socket index local.
func (r *Receiver) ReceiveOn(local int, frame []byte, endpoint netip.AddrPort, now time.Time) (ReceiveResult, error) {
	return r.ReceiveVia(local, frame, endpoint, now, true)
}

// ReceiveVia is ReceiveOn that also says whether the datagram arrived over
// UDP (true) or a stream carrier (false); only a UDP CHALLENGE can complete a
// UDP recovery.
func (r *Receiver) ReceiveVia(local int, frame []byte, endpoint netip.AddrPort, now time.Time, viaUDP bool) (ReceiveResult, error) {
	return r.receiveVia(local, frame, endpoint, now, viaUDP, nil)
}

// ReceiveViaECN is ReceiveVia with the ECN codepoint observed on the outer
// IP header. It applies RFC 6040 to decapsulated IP payloads carried by data
// frames. Pass only the low two bits of the outer DS field.
func (r *Receiver) ReceiveViaECN(local int, frame []byte, endpoint netip.AddrPort, now time.Time, viaUDP bool, outerECN byte) (ReceiveResult, error) {
	return r.receiveVia(local, frame, endpoint, now, viaUDP, &outerECN)
}

func (r *Receiver) propagateOuterECN(p *receivePath, inner []byte, outerECN *byte) bool {
	if outerECN == nil || p == nil || !p.ecnLocal {
		return true
	}
	if *outerECN == 3 {
		r.stats.OuterECNCE++
	}
	innerECN, validIP := packetECN(inner)
	if validIP && innerECN == 0 && *outerECN == 3 {
		r.stats.InnerECNDropped++
		return false
	}
	propagated, err := PropagateTunnelECN(inner, *outerECN)
	if err != nil {
		r.stats.Malformed++
		r.stats.MalformedInnerPacket++
		r.flaw(MalformedInner, inner)
		r.noteMalformed("inner-packet", inner, netip.AddrPort{})
		return false
	}
	propagatedECN, _ := packetECN(propagated)
	if propagatedECN != innerECN {
		r.stats.InnerECNPropagated++
		copy(inner, propagated)
	}
	return true
}

func packetECN(packet []byte) (byte, bool) {
	trafficClass, ok := innerTrafficClass(packet)
	return trafficClass & 3, ok
}

// noteMalformed keeps a one-line description of the most recent malformed frame for the status document.
func (r *Receiver) noteMalformed(why string, b []byte, from netip.AddrPort) {
	head := b
	if len(head) > 24 {
		head = head[:24]
	}
	r.stats.MalformedLast = fmt.Sprintf("%s len=%d from=%s head=%x", why, len(b), from, head)
}

func (r *Receiver) receiveVia(local int, frame []byte, endpoint netip.AddrPort, now time.Time, viaUDP bool, outerECN *byte) (ReceiveResult, error) {
	var out ReceiveResult
	r.noteRun(now)
	key := PathKey{local, endpoint}
	r.cur = key
	timestamp := r.seconds(now)
	// Provisioning is authenticated inside READY, but it can make that control
	// datagram larger than the configured data MTU. Bound the exception tightly.
	provisioningReady := r.role == "client" && len(frame) > r.mtu && len(frame) <= r.mtu+gatewayProvisioningMaxExtension && len(frame) > 36 && frame[36] == Ready
	if len(frame) > r.mtu && !provisioningReady {
		r.stats.Oversize++
		r.stats.OversizeLargest = max(r.stats.OversizeLargest, uint64(len(frame)))
		return out, nil
	}
	if !endpoint.IsValid() {
		r.stats.Malformed++
		r.stats.MalformedBadEndpoint++
		r.flaw(MalformedEndpoint, frame)
		return out, nil
	}
	wireLen := len(frame)
	if IsCompact(frame) {
		full, xerr := r.codec.Expand(frame)
		if xerr != nil {
			r.stats.AuthenticationErrors++
			r.flaw(MalformedCompact, frame)
			return out, nil
		}
		frame = full
	}
	packet, err := r.codec.Decode(frame)
	if err != nil {
		if err == ErrAuthentication {
			r.stats.AuthenticationErrors++
			r.flaw(MalformedAuth, frame)
		} else {
			r.stats.Malformed++
			r.stats.MalformedDecode++
			r.flaw(frameFault(frame, r.codec.Session[:]), frame)
			r.noteMalformed("decode: "+err.Error(), frame, endpoint)
		}
		return out, nil
	}
	h := packet.Header
	payload := packet.Payload
	if h.Kind == StripedShort {
		// Rebuild the canonical Striped payload so everything below sees one format.
		full, ok := expandStripedShort(payload)
		if !ok {
			r.stats.Malformed++
			r.flaw(MalformedStripedShort, frame)
			return out, nil
		}
		h.Kind, payload = Striped, full
	}
	if r.role == "client" && r.paths[key] == nil {
		r.stats.Malformed++ // configured peer only, as in the Python client
		r.stats.MalformedUnknownPath++
		r.flaw(MalformedUnknownPeer, frame)
		r.noteMalformed(fmt.Sprintf("unknown-path local=%d", local), frame, endpoint)
		return out, nil
	}
	r.stats.Authenticated++
	r.stats.WireRX += uint64(wireLen + 28)
	p := r.paths[key]
	if p != nil {
		p.wireRX += uint64(wireLen + 28)
	}
	if h.Kind >= Hello && h.Kind <= Ready {
		if r.role == "client" {
			returned := false
			if h.Kind == Challenge && viaUDP && len(payload) == 32 {
				if rec, ok := r.recovery[local]; ok && now.Sub(rec.at) < handshakeLifetime &&
					subtle.ConstantTimeCompare(payload[16:], rec.nonce[:]) == 1 {
					p.hello.Restart(rec.nonce, now)
					delete(r.recovery, local)
					returned = true
				}
			}
			res, err := r.clientHandshake(p, packet, now)
			res.ReturnToUDP = returned
			res.Authenticated = p.ready
			return res, err
		}
		if h.Kind == Reset && h.Sequence == math.MaxUint64 {
			r.stats.HandshakeRejected++
			return out, nil
		}
		reply, ok, err := r.handshake.Handle(packet, endpoint, now)
		if err != nil {
			return out, err
		}
		if !ok {
			r.stats.HandshakeRejected++
			return out, nil
		}
		if reply.AdoptPeer {
			if len(r.paths) > 0 {
				r.stats.PeerRestarts++
			}
			clear(r.paths)
			clear(r.probes)
			r.policyEnabled = false
			r.replay = ReplayWindow{}
			r.dataHigh, r.dataHighAt = 0, time.Time{}
			r.floor = h.Sequence + 1
			r.reorder, _ = NewReorder(DefaultReorderConfig())
			r.fecReset()
			r.copies = newCopyLedger()
			r.reorder.config.Timeout = r.reorderBase
			p = nil
		}
		if reply.Kind == Ready && reply.FreshProof {
			p = r.paths[key]
			if p == nil {
				p, err = r.newPath(local, endpoint, now)
				if err != nil {
					return out, err
				}
			}
			wasReady := p.ready
			p.ready = true
			if !wasReady && p.mtu != nil {
				p.mtu.PathChanged()
			}
			p.touch(now)
			if h.Sequence > p.lastSequence {
				p.lastSequence = h.Sequence
			}
		}
		err = r.write(reply.Kind, reply.Payload, local, endpoint, &out)
		return out, err
	}
	if !r.handshake.hasPeer || h.Prefix != r.handshake.peer {
		r.stats.HandshakeRejected++
		return out, nil
	}
	var epoch uint64
	hasEpoch := false
	if h.Kind == Probe && len(payload) == 24 {
		epoch = binary.BigEndian.Uint64(payload)
		hasEpoch = true
	}
	if h.Kind == Striped && len(payload) >= 24 {
		epoch = binary.BigEndian.Uint64(payload[16:])
		hasEpoch = true
	}
	var migrated *receivePath
	if hasEpoch && r.role == "server" {
		for _, candidate := range r.paths {
			if candidate.ready && candidate.hasEpoch && candidate.rxEpoch == epoch && candidate.key() != key {
				migrated = candidate
				break
			}
		}
	}
	if (p == nil && migrated == nil) || (p != nil && !p.ready) {
		if r.role == "client" && p != nil {
			// Genuine server traffic on a link whose handshake this client has
			// restarted: unusable until the new handshake ends, and the other
			// link carries a copy. Not a protocol rejection.
			r.stats.IgnoredWhileRestarting++
			return out, nil
		}
		r.stats.HandshakeRejected++
		return out, nil
	}
	if h.Sequence < r.floor {
		r.stats.FloorDrops++
		return out, nil
	}
	verdict := r.replay.Check(h.Sequence)
	if verdict != ReplayNew {
		switch verdict {
		case ReplayTooOld:
			r.stats.ReplayTooOld++
		case ReplayTooFar:
			r.stats.ReplayTooFar++
		}
		r.stats.Duplicates++
		if h.Kind == DataCopy && p != nil && verdict == ReplayDuplicate {
			r.noteCopy(p, key, h.Sequence, timestamp)
		}
		return out, nil
	}
	r.replay.Accept(h.Sequence)
	valid := true
	switch h.Kind {
	case Probe, Pong:
		valid = len(payload) == 24
	case Striped:
		valid = len(payload) >= 24
	case Feedback:
		valid = len(payload) >= 28 && binary.BigEndian.Uint32(payload[24:]) <= 1000000
		if len(payload) > 28 {
			if len(payload) < feedbackSackSize {
				valid = false
			} else if _, ok := decodeMissed(payload[feedbackSackSize:]); !ok {
				valid = false
			}
		}
	case Repair:
		valid = len(payload) == 16
	case LinkPolicy:
		valid = len(payload) == 26
	case LinkPolicyAck:
		valid = r.role == "client" && len(payload) == 32
	case MTUProbeKind:
		valid = len(payload) >= 12
	case MTUAck:
		valid = len(payload) == 12
	case RepairNA:
		valid = len(payload) == 16
	case CopyReport:
		valid = len(payload) == 24
	case Supervision:
		valid = validSupervision(payload)
	case VersionReq, VersionInfo:
		valid = len(payload) <= 64
	case ExitLoad:
		valid = r.role == "client" && len(payload) > 0 && len(payload) <= MaxExitLoadReport
	case GatewayProvisioningUpdate:
		valid = r.role == "client" && len(payload) <= gatewayProvisioningMaxExtension
	case Parity:
		valid = len(payload) >= parityHeader+2
	case ParityRS:
		valid = len(payload) >= rsHeader+2
	case BFD:
		valid = len(payload) == bfdPayload
	}
	if !valid {
		r.stats.Malformed++
		r.stats.MalformedControl++
		r.flaw(MalformedPayloadSize, frame)
		r.noteMalformed(fmt.Sprintf("bad-payload kind=%d", h.Kind), frame, endpoint)
		return out, nil
	}
	if migrated != nil {
		if h.Sequence <= migrated.lastSequence {
			r.stats.HandshakeRejected++
			return out, nil
		}
		delete(r.paths, migrated.key())
		migrated.local, migrated.endpoint = local, endpoint
		r.paths[key] = migrated
		p = migrated
		p.wireRX += uint64(len(frame) + 28)
		r.stats.PathMigrations++
	}
	if (h.Kind == Data || h.Kind == Striped || h.Kind == Parity || h.Kind == ParityRS) && p.policy != nil && (p.policy.Blocked || p.policy.Role == Never) {
		r.stats.PolicyDrops++
		return out, nil
	}
	if p.touch(now) {
		r.stats.PathStalls++
	}
	if p.fast != nil && r.fast != nil {
		p.fast.noteRx(r.fast.origin, now)
	}
	out.Authenticated = true
	if h.Sequence > p.lastSequence {
		p.lastSequence = h.Sequence
	}
	if !p.hasEpoch && hasEpoch {
		p.rxEpoch = epoch
		p.hasEpoch = true
	}
	switch h.Kind {
	case BFD:
		r.bfdReceived(p, payload, now)
	case Probe:
		err = r.write(Pong, payload, local, endpoint, &out)
	case Pong:
		var token [24]byte
		copy(token[:], payload)
		if probe, ok := r.probes[token]; ok && probe.path == p {
			delete(r.probes, token)
			p.probeAcked++
			sample := math.Max(.000001, now.Sub(probe.at).Seconds())
			if !p.hasRTT {
				p.rtt = sample
				p.jitter = sample / 2
				p.hasRTT = true
			} else {
				p.jitter = .75*p.jitter + .25*math.Abs(sample-p.rtt)
				p.rtt = .8*p.rtt + .2*sample
			}
			r.updateReorderBudget()
		}
	case Feedback:
		epoch, sequence, delivered := binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:]), binary.BigEndian.Uint64(payload[16:])
		if epoch == p.txEpoch && p.hasFeedback && sequence == p.acceptedSequence && delivered == p.acceptedBytes {
			r.stats.FeedbackDuplicates++
		} else if epoch == p.txEpoch && r.acknowledge(p, payload, &out, sequence, delivered, timestamp) {
			p.hasFeedback = true
			p.acceptedSequence = sequence
			p.acceptedBytes = delivered
			r.stats.FeedbackReceived++
		} else {
			r.stats.FeedbackRejected++
		}
	case LinkPolicy:
		if r.role != "server" {
			r.stats.Malformed++
			r.flaw(MalformedRole, frame)
			break
		}
		revision, policy, decodeErr := decodePolicy(payload)
		if decodeErr != nil || (revision == p.policyRevision && p.policy != nil && policy != *p.policy) {
			r.stats.Malformed++
			r.flaw(MalformedPolicy, frame)
			break
		}
		if p.policy == nil || revision >= p.policyRevision {
			p.policy = &policy
			p.policyRevision = revision
			r.policyEnabled = true
			p.pacer.SetRate(policy.DownloadMbps, timestamp)
			p.budget.SeedFromPolicy(policy.DownloadMbps, r.policySeed)
		}
		ack := make([]byte, 32)
		binary.BigEndian.PutUint64(ack, p.policyRevision)
		binary.BigEndian.PutUint64(ack[8:], p.txEpoch)
		binary.BigEndian.PutUint64(ack[16:], p.wireTX+Overhead+32+28)
		binary.BigEndian.PutUint64(ack[24:], p.wireRX)
		err = r.write(LinkPolicyAck, ack, local, endpoint, &out)
	case VersionReq:
		if r.role != "server" {
			r.stats.Malformed++
			r.flaw(MalformedRole, frame)
			break
		}
		r.peerVersion, p.ecnPeer, p.shortPeer = parseVersionRequest(payload)
		if p.ecnPeer {
			r.stats.ECNCapabilityReceived++
		}
		if p.ecnPeer && p.ecnLocal {
			r.stats.ECNCapabilitySent++
		}
		err = r.write(VersionInfo, r.versionInfo(p), local, endpoint, &out)
	case VersionInfo:
		if r.role != "client" {
			r.stats.Malformed++
			r.flaw(MalformedRole, frame)
			break
		}
		r.peerVersion, r.peerState, p.ecnPeer, p.shortPeer = parseVersionInfo(payload)
		if p.ecnPeer {
			r.stats.ECNCapabilityReceived++
		}
	case ExitLoad:
		r.peerLoad, r.peerLoadAt = append(r.peerLoad[:0], payload...), now
	case GatewayProvisioningUpdate:
		provisioning, decodeErr := decodeGatewayProvisioning(payload)
		if decodeErr != nil {
			r.stats.Malformed++
			r.flaw(MalformedProvisioning, frame)
			break
		}
		if r.provisioning != nil && provisioning.Revision <= r.provisioning.Revision {
			break
		}
		r.provisioning = provisioning
	case LinkPolicyAck:
		// Only a client with a policy of its own can be acknowledged.
		revision, epoch := binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:])
		if p.policy == nil {
			r.stats.Malformed++
			r.flaw(MalformedAckNoPolicy, frame)
			break
		}
		if revision != p.policyRevision || (p.hasEpoch && p.rxEpoch != epoch) {
			break
		}
		p.rxEpoch, p.hasEpoch = epoch, true
		p.policyConfirmed = true
	case Repair:
		out.Repairs = append(out.Repairs, MissingPacket{binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:])})
		out.RepairPaths = append(out.RepairPaths, PathKey{local, endpoint})
	case Striped:
		if !p.hasEpoch || (p.rxEpoch != epoch && h.Sequence > p.stripeHighest) {
			p.rxEpoch = epoch
			p.hasEpoch = true
			p.stripeBytes = 0
			p.stripeAt = time.Time{}
			p.sack = sackWindow{}
		}
		if p.rxEpoch == epoch {
			// A later frame arrived ahead of a missing one: report it now rather than at the next
			// timer, since the sender cannot start repairing until it hears. Rate limited, because
			// a striped flow sees the other path's frames as gaps too.
			gap := p.sack.seen && h.Sequence > p.sack.high+1 && h.Sequence-p.sack.high < sackBits
			p.sack.Note(h.Sequence)
			p.stripeBytes += uint64(len(frame))
			if p.stripeAt.IsZero() || h.Sequence > p.stripeHighest {
				p.stripeHighest = h.Sequence
				p.stripeAt = now
			}
			p.feedbackDue = true
			if gap && p.feedbackAllowed(now) && (p.lastFeedback.IsZero() || now.Sub(p.lastFeedback) >= gapFeedbackGap) {
				if ferr := r.sendFeedback(p, now, &out); ferr != nil {
					return out, ferr
				}
				r.stats.GapFeedback++
			}
		}
		if !r.propagateOuterECN(p, payload[24:], outerECN) {
			return out, nil
		}
		r.stats.PayloadPackets++
		r.stats.PayloadBytes += uint64(len(payload) - 24)
		flow, number := binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:])
		duplicates := r.reorder.stats.Duplicates
		if r.arrived != nil {
			r.arrived(MissingPacket{flow, number}, now)
		}
		r.reorder.SetEvidenceHold(r.evidenceHold)
		r.reorder.SetExpectedLines(len(r.expectedCopyPaths(now)))
		out.Deliver = r.reorder.PushVia(flow, number, payload[24:], now, PathKey{local, endpoint})
		r.accountArrival(p, flow, number, r.reorder.stats.Duplicates != duplicates, now)
		for _, hit := range r.fecData(flow, number, payload[24:], now) {
			out.Deliver = append(out.Deliver, r.reorder.Push(hit.flow, hit.number, hit.payload, now)...)
		}
	case Parity:
		r.stats.FECParity++
		if hit := r.fecParity(payload, now); hit.payload != nil {
			out.Deliver = append(out.Deliver, r.reorder.Push(hit.flow, hit.number, hit.payload, now)...)
		}
	case ParityRS:
		r.stats.FECParity++
		for _, hit := range r.fecParityRS(payload, now) {
			out.Deliver = append(out.Deliver, r.reorder.Push(hit.flow, hit.number, hit.payload, now)...)
		}
	case MTUProbeKind:
		// Answer with the size actually received, as the Python peer does.
		reply := make([]byte, 12)
		copy(reply, payload[:8])
		binary.BigEndian.PutUint32(reply[8:], uint32(len(frame)))
		err = r.write(MTUAck, reply, local, endpoint, &out)
	case MTUAck:
		if p.mtu != nil && p.mtu.Acknowledge(binary.BigEndian.Uint64(payload), int(binary.BigEndian.Uint32(payload[8:])), timestamp) {
			p.mtuAcks++
		}
	case RepairNA:
		r.repairUnavailable++
		out.Unavailable = append(out.Unavailable, MissingPacket{binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:])})
	case Supervision:
		p.peerSup, p.peerSupAt = parseSupervision(payload), now
	case CopyReport:
		p.peerCopy = [3]uint64{binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:]), binary.BigEndian.Uint64(payload[16:])}
	case Data, DataCopy:
		if !r.propagateOuterECN(p, payload, outerECN) {
			return out, nil
		}
		if h.Kind == DataCopy {
			r.copies.First(h.Sequence, p.key(), r.expectedCopyPaths(now), timestamp)
		}
		r.stats.PayloadPackets++
		r.stats.PayloadBytes += uint64(len(payload))
		if h.Sequence < r.dataHigh && r.dataHighAt.After(time.Time{}) {
			r.stats.DataReordered++
			late := float64(now.Sub(r.dataHighAt)) / float64(time.Millisecond)
			if late > r.stats.DataReorderMaxMS {
				r.stats.DataReorderMaxMS = late
			}
			if late > 5 {
				r.stats.DataReorderedOver5ms++
			}
			if late > 20 {
				r.stats.DataReorderedOver20ms++
			}
		} else {
			r.dataHigh, r.dataHighAt = h.Sequence, now
		}
		out.Deliver = append(out.Deliver, payload)
	}
	return out, err
}

// gapFeedbackGap is the least time between feedback frames sent because of a gap. The regular
// path sends at most every 20 ms; a gap may send sooner, but a striped flow sees the other path's
// frames as gaps, so it is bounded to 100 frames a second per path.
const gapFeedbackGap = 10 * time.Millisecond

// feedbackAllowed reports whether feedback may be sent on p at all.
func (p *receivePath) feedbackAllowed(now time.Time) bool {
	if p.policy != nil && (p.policy.Blocked || p.policy.Role == Never) {
		return false
	}
	return p.ready && !p.stripeAt.IsZero() && now.Sub(p.last) < 3*time.Second
}

// sendFeedback queues one feedback frame for p. The frame carries a bitmap of the sequences
// received on this path, so the peer learns exactly which frames were lost instead of waiting
// out a timer.
func (r *Receiver) sendFeedback(p *receivePath, now time.Time, out *ReceiveResult) error {
	payload := make([]byte, feedbackSackSize, feedbackSackSize+1+sackMissMax*sackMissSize)
	binary.BigEndian.PutUint64(payload, p.rxEpoch)
	binary.BigEndian.PutUint64(payload[8:], p.stripeHighest)
	binary.BigEndian.PutUint64(payload[16:], p.stripeBytes)
	hold := now.Sub(p.stripeAt) / time.Microsecond
	if hold < 0 {
		hold = 0
	}
	if hold > 1000000 {
		hold = 1000000
	}
	binary.BigEndian.PutUint32(payload[24:], uint32(hold))
	base, bits := p.sack.Report()
	binary.BigEndian.PutUint64(payload[28:], base)
	copy(payload[36:], bits)
	payload = encodeMissed(payload, p.sack.Missed())
	if err := r.write(Feedback, payload, p.local, p.endpoint, out); err != nil {
		return err
	}
	p.feedbackDue = false
	p.lastFeedback = now
	return nil
}

// pathSilenceLimit is how long a ready path may be silent before the client throws its session away and
// re-handshakes it; healthyPeerSilenceLimit applies while another ready path is still being heard. A bonded
// client loses nothing by waiting (BFD already steers traffic off the silent path, and probes keep flowing so a
// recovering line comes straight back), whereas a restart takes the path out of service for the whole
// handshake, many seconds on a congested exit.
const (
	pathSilenceLimit            = 3 * time.Second
	healthyPeerSilenceLimit     = 12 * time.Second
	healthyPeerHeardWithinLimit = time.Second
)

func (r *Receiver) silenceLimit(p *receivePath, now time.Time) time.Duration {
	if r.role != "client" {
		return pathSilenceLimit
	}
	for _, q := range r.paths {
		if q != p && q.ready && !q.parked && now.Sub(q.last) < healthyPeerHeardWithinLimit {
			return healthyPeerSilenceLimit
		}
	}
	return pathSilenceLimit
}

func (r *Receiver) Tick(now time.Time) (ReceiveResult, error) {
	r.noteRun(now)
	r.tuneReorder(now)
	r.pruneStalePaths(now)
	out := ReceiveResult{Deliver: r.reorder.Poll(now)}
	if err := r.resolveCopies(now, &out); err != nil {
		return out, err
	}
	if err := r.announceState(now, &out); err != nil {
		return out, err
	}
	if err := r.announceLoad(now, &out); err != nil {
		return out, err
	}
	for _, p := range r.paths {
		if !p.feedbackAllowed(now) {
			continue
		}
		interval := 100 * time.Millisecond
		if p.feedbackDue {
			interval = 20 * time.Millisecond
		}
		if !p.lastFeedback.IsZero() && now.Sub(p.lastFeedback) < interval {
			continue
		}
		if err := r.sendFeedback(p, now, &out); err != nil {
			return out, err
		}
	}
	r.fastPublish(now)
	if r.probeInterval > 0 {
		for _, p := range r.paths {
			if p.parked || !p.ready || now.Sub(p.last) >= r.silenceLimit(p, now) || (p.policy != nil && (p.policy.Blocked || p.policy.Role == Never)) {
				continue
			}
			r.bfdEvaluate(p, now) // every tick, so detection is not quantised to the BFD interval
			if err := r.bfdSend(p, now, &out); err != nil {
				return out, err
			}
		}
	}
	if r.probeInterval > 0 && (r.lastProbe.IsZero() || now.Sub(r.lastProbe) >= r.probeInterval) {
		r.lastProbe = now
		for token, probe := range r.probes {
			if now.Sub(probe.at) >= 3*time.Second {
				probe.path.probeLost++
				delete(r.probes, token)
			}
		}
		for _, p := range r.paths {
			if p.parked {
				continue
			}
			if r.role == "client" && (!p.ready || now.Sub(p.last) >= r.silenceLimit(p, now)) {
				if err := r.clientPoll(p, now, &out); err != nil {
					return out, err
				}
				continue
			}
			if r.role == "client" && p.policy != nil && p.ready {
				disabled := p.policy.Blocked || p.policy.Role == Never
				if !p.policyConfirmed || (!disabled && now.Sub(p.policySent) >= time.Second) {
					if err := r.sendPolicy(p, now, &out); err != nil {
						return out, err
					}
				}
			}
			if r.role == "client" && p.ready && now.Sub(p.last) < 3*time.Second {
				every := 5 * time.Second // a restarted server shows its new build within seconds
				if r.peerVersion == "" {
					every = 2 * time.Second // not known yet (or the server predates this frame)
				}
				if p.versionAsked.IsZero() || now.Sub(p.versionAsked) >= every {
					p.versionAsked = now
					if err := r.write(VersionReq, r.versionRequest(p), p.local, p.endpoint, &out); err != nil {
						return out, err
					}
					if p.ecnLocal {
						r.stats.ECNCapabilitySent++
					}
				}
			}
			if !p.ready || now.Sub(p.last) >= 3*time.Second || (p.policy != nil && (p.policy.Blocked || p.policy.Role == Never)) {
				continue
			}
			var token [24]byte
			binary.BigEndian.PutUint64(token[:], p.txEpoch)
			if _, err := rand.Read(token[8:]); err != nil {
				return out, err
			}
			if len(r.probes) >= 256 {
				break
			}
			r.probes[token] = pendingProbe{now, p}
			if err := r.write(Probe, token[:], p.local, p.endpoint, &out); err != nil {
				return out, err
			}
			if p.mtu != nil {
				for _, probe := range p.mtu.Due(r.seconds(now), p.rtt, randomNonce) {
					body := make([]byte, probe.Size-Overhead)
					binary.BigEndian.PutUint64(body, probe.Nonce)
					binary.BigEndian.PutUint32(body[8:], uint32(probe.Size))
					if err := r.write(MTUProbeKind, body, p.local, p.endpoint, &out); err != nil {
						return out, err
					}
				}
			}
		}
	}
	return out, nil
}
func randomNonce() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// firstArrival remembers when a packet was first delivered, so the later copy on another
// path can be timed against it (the PRP/802.1CB per-LAN accounting).
type firstArrival struct {
	key uint64
	at  time.Time
}

// accountArrival records which path delivered a packet first and, for the redundant copy,
// how long after the winner it arrived: the skew between the paths.
func (r *Receiver) accountArrival(p *receivePath, flow, number uint64, duplicate bool, now time.Time) {
	key := (flow*0x9E3779B97F4A7C15 ^ number) * 0x9E3779B97F4A7C15
	if key == 0 {
		key = 1
	}
	slot := &r.firsts[key>>48]
	if !duplicate {
		p.firstWins++
		*slot = firstArrival{key, now}
		return
	}
	p.lateCopies++
	if slot.key != key {
		return
	}
	// A path still inside its post-flap hold-down (bfd.go) has resumed hearing the peer but has not
	// yet proven itself, so packets catching up through it land well behind the other path by
	// design. Counting that catch-up lag as skew would read a reconnect as a degraded path and feed
	// the reorder budget (updateReorderBudget) a number that has nothing to do with the path's real
	// duplicate-arrival spread.
	if !p.bfd.up && !p.bfd.goodSince.IsZero() {
		return
	}
	ms := float64(now.Sub(slot.at)) / float64(time.Millisecond)
	if ms < 0 {
		return
	}
	if p.skewMS == 0 {
		p.skewMS = ms
	} else {
		p.skewMS = .9*p.skewMS + .1*ms
	}
	p.skewMaxMS = math.Max(p.skewMaxMS*.999, ms)
	r.skewSamples++
	r.skewPeakMS = math.Max(r.skewPeakMS*.999, ms)
}

// reorderCeiling bounds how long (seconds, before scaling) one hole may hold back a flow.
// With every packet duplicated on a second path, the copy lands within the path skew, so
// a hole older than this is a real loss and waiting longer only builds a burst behind it.
const reorderCeiling = .1

func (r *Receiver) updateReorderBudget() {
	if r.labMode {
		r.reorder.config.Timeout = r.reorderBase
		r.reorder.config.UDPTimeout = r.reorderBase
		return
	}
	count := 0
	minimum, maximum, jitter := math.Inf(1), 0., 0.
	fastRTT, fastJitter := math.Inf(1), 0.
	for _, p := range r.paths {
		if p.ready && p.hasRTT {
			count++
			minimum = math.Min(minimum, p.rtt)
			if p.rtt < fastRTT {
				fastRTT, fastJitter = p.rtt, p.jitter
			}
			maximum = math.Max(maximum, p.rtt)
			jitter = math.Max(jitter, p.jitter)
		}
	}
	timeout := r.reorderBase.Seconds()
	scale := math.Max(1, r.reorderScale)
	if count >= 2 {
		timeout = math.Min(reorderCeiling*scale, scale*math.Max(timeout, math.Max((maximum-minimum)/2, maximum/2)+4*jitter+timeout))
	}
	// The copy lands within the measured skew of the first: waiting much longer for a hole
	// to fill only adds latency. Applies once enough duplicates have been timed.
	if r.skewSamples >= 200 {
		timeout = math.Min(timeout, math.Max(r.reorderBase.Seconds(), 2*r.skewPeakMS/1000+4*jitter))
	}
	// A hole is the slower path's copy: wait for its spread plus jitter, never the whole
	// budget, so a jittery Starlink path cannot hold every segment back.
	if count >= 2 {
		timeout = math.Min(timeout, math.Max(r.reorderBase.Seconds(), (maximum-minimum)/2+4*jitter))
	}
	udp := timeout
	if count >= 2 {
		udp = math.Min(timeout, math.Max(r.reorderBase.Seconds(), (maximum-minimum)/2+2*jitter))
	}
	if r.udpScale > 1 {
		udp = math.Min(timeout, udp*r.udpScale)
	}
	// A hole in a TCP flow is repaired by a resend, which needs a round trip: wait for it
	// (the slowest ready path's RTT plus jitter) instead of skipping the gap before the repair can
	// arrive, which TCP reads as loss. UDP keeps its own short timeout, so game traffic is not delayed.
	if count >= 2 {
		// With two or more lines the repair for a hole comes back over whichever line answers first, so the
		// round trip that matters is the FAST line's, not the slowest line's. A slow or jittery line must not set
		// how long the fast line waits: the wait is one fast round trip plus the slow copy's expected skew.
		repair := 1.25*fastRTT + 4*fastJitter + .005 + (maximum-minimum)/2
		timeout = math.Max(r.reorderBase.Seconds(), math.Min(tcpHoleCeiling, repair))
	} else if count >= 1 {
		timeout = math.Max(timeout, math.Min(tcpHoleCeiling, 1.25*maximum+4*jitter+.005))
	}
	r.reorder.config.Timeout = time.Duration(timeout * float64(time.Second))
	r.reorder.config.UDPTimeout = time.Duration(udp * float64(time.Second))
}

// tcpHoleCeiling bounds how long a TCP hole may hold a flow while its repair is on the way.
const tcpHoleCeiling = .25

type recoveryState struct {
	nonce [16]byte
	at    time.Time
}

// StartRecovery builds a HELLO with a fresh nonce for the client path on local
// socket local; the caller sends it over UDP (DirectUDP). A UDP CHALLENGE that
// echoes the nonce within the handshake lifetime sets ReturnToUDP and restarts
// the path handshake with that nonce (Node._udp_recovery).
func (r *Receiver) StartRecovery(local int, now time.Time) (Datagram, error) {
	if r.role != "client" {
		return Datagram{}, errNotClient
	}
	var path *receivePath
	for _, p := range r.paths {
		if p.local == local {
			path = p
			break
		}
	}
	if path == nil || path.parked {
		return Datagram{}, ErrFrame
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Datagram{}, err
	}
	if r.recovery == nil {
		r.recovery = map[int]recoveryState{}
	}
	r.recovery[local] = recoveryState{nonce, now}
	frame, err := r.codec.Encode(Hello, nonce[:])
	if err != nil {
		return Datagram{}, err
	}
	return Datagram{Endpoint: path.endpoint, Frame: frame, Local: local, DirectUDP: true}, nil
}

func newCopyLedger() *CopyLedger[PathKey] {
	l, _ := NewCopyLedger[PathKey](4096)
	return l
}

const copyReportInterval = 500 * time.Millisecond

// expectedCopyPaths lists the paths a replicated packet should arrive on. It is rebuilt at
// most every expectedRefresh rather than for every packet: a game flow sends thousands of
// copies a second and the set of ready paths changes far more slowly.
const expectedRefresh = 20 * time.Millisecond

func (r *Receiver) expectedCopyPaths(now time.Time) []PathKey {
	if r.expectedAt.IsZero() || now.Sub(r.expectedAt) >= expectedRefresh || now.Before(r.expectedAt) {
		r.expected = r.expected[:0]
		for _, e := range (&Sender{r: r}).eligible(now, true) {
			r.expected = append(r.expected, e.key())
		}
		r.expectedAt = now
	}
	return r.expected
}

// noteCopy is Node._note_copy: a further copy of a replicated packet arrived.
func (r *Receiver) noteCopy(p *receivePath, key PathKey, sequence uint64, now float64) {
	kind, lag, ok := r.copies.Duplicate(sequence, key, now)
	if !ok {
		return
	}
	ms := lag * 1000
	if !p.hasCopyLag {
		p.copyLagMS, p.hasCopyLag = ms, true
	} else {
		p.copyLagMS = .8*p.copyLagMS + .2*ms
	}
	if kind == DuplicateLate {
		if p.copyMissed > 0 {
			p.copyMissed--
		}
		p.copyLate++
	}
}

// copyResolveDelay is Node._copy_resolve_delay.
func (r *Receiver) copyResolveDelay() float64 {
	var n int
	var lo, hi, jitter float64
	for _, p := range r.paths {
		if !p.ready || !p.hasRTT {
			continue
		}
		ms := p.rtt * 1000
		if n == 0 || ms < lo {
			lo = ms
		}
		if n == 0 || ms > hi {
			hi = ms
		}
		jitter = math.Max(jitter, p.jitter*1000)
		n++
	}
	if n < 2 {
		return .05
	}
	spread := (hi - lo) / 2000
	return math.Min(.25, math.Max(.05, spread+4*(jitter/1000)+.02))
}

// resolveCopies scores replicated copies and reports the cumulative counters
// to the peer (Node.maintenance, after the reorder poll).
func (r *Receiver) resolveCopies(now time.Time, out *ReceiveResult) error {
	if r.copies.HasPending() {
		for _, o := range r.copies.Resolve(r.seconds(now), r.copyResolveDelay()) {
			if t := r.paths[o.Identity]; t != nil {
				if o.Outcome == CopySeen {
					t.copySeen++
				} else {
					t.copyMissed++
				}
			}
		}
	}
	for _, p := range r.paths {
		counters := [3]uint64{p.copySeen, p.copyMissed, p.copyLate}
		if counters == p.copyReported || !p.ready || now.Sub(p.last) >= 3*time.Second || now.Sub(p.lastCopyReport) < copyReportInterval {
			continue
		}
		payload := make([]byte, 24)
		for i, v := range counters {
			binary.BigEndian.PutUint64(payload[8*i:], v)
		}
		if err := r.write(CopyReport, payload, p.local, p.endpoint, out); err != nil {
			return err
		}
		p.copyReported, p.lastCopyReport = counters, now
	}
	return r.supervise(now, out)
}

// tuneReorder reviews the reorder wait every few seconds. TCP packets that keep
// arriving after the receiver gave up mean the wait is shorter than the real delay
// spread, so it widens (up to 1.6x); when they stop it relaxes back. UDP is
// excluded on purpose: its wait is deliberately short and late packets are delivered.
// UDP lateness thresholds: the share of delivered packets that arrive after their hole was skipped.
const (
	udpRaiseRate = 0.003
	udpLowerRate = 0.0005
	maxUDPScale  = 1.5
)

func (r *Receiver) tuneReorder(now time.Time) {
	const (
		period    = 5 * time.Second
		maxScale  = 1.6
		raiseRate = 0.003
		lowerRate = 0.0005
	)
	if r.reorderScale == 0 {
		r.reorderScale = 1
	}
	if r.tuneAt.IsZero() {
		r.tuneAt = now
		return
	}
	if now.Sub(r.tuneAt) < period {
		return
	}
	st := r.reorder.Stats()
	dLate, dDeliv := st.LateTCP-r.tuneLate, st.Delivered-r.tuneDeliv
	dLateUDP := st.LateUDP - r.tuneLateUDP
	r.tuneAt, r.tuneLate, r.tuneDeliv, r.tuneLateUDP = now, st.LateTCP, st.Delivered, st.LateUDP
	if dDeliv < 2000 {
		return
	}
	rate := float64(dLate) / float64(dDeliv)
	switch {
	case rate > raiseRate:
		r.reorderScale = math.Min(maxScale, r.reorderScale*1.15)
	case rate < lowerRate:
		r.reorderScale = math.Max(1, r.reorderScale*0.95)
	}
	// UDP gets its own scale (RACK's adaptive reordering window): a UDP packet arriving after its hole was
	// skipped is delivered anyway, but the receiving app sees it as reordering, which QUIC and games read as
	// loss. Widen the wait only while that keeps happening, and only a little: every UDP hole is held for it.
	if r.udpScale == 0 {
		r.udpScale = 1
	}
	switch rateUDP := float64(dLateUDP) / float64(dDeliv); {
	case rateUDP > udpRaiseRate:
		r.udpScale = math.Min(maxUDPScale, r.udpScale*1.1)
	case rateUDP < udpLowerRate:
		r.udpScale = math.Max(1, r.udpScale*0.95)
	}
	r.stats.ReorderScale = r.reorderScale
	r.stats.ReorderScaleUDP = r.udpScale
	r.updateReorderBudget()
}

// stalePathAfter is how long a server path may stay silent before it is forgotten. A client whose NAT
// mapping changes arrives from a new port and the old path never speaks again; without this it stays
// "ready", keeps receiving copies and counts as a path. A line that really comes back simply handshakes
// again.
const stalePathAfter = 2 * time.Minute

// pruneStalePaths drops silent server paths, but only while some other path is alive, so a full outage
// never empties the table.
func (r *Receiver) pruneStalePaths(now time.Time) {
	if r.role != "server" || len(r.paths) < 2 {
		return
	}
	alive := false
	for _, p := range r.paths {
		if p.ready && now.Sub(p.last) < 3*time.Second {
			alive = true
			break
		}
	}
	if !alive {
		return
	}
	for k, p := range r.paths {
		if !p.last.IsZero() && now.Sub(p.last) > stalePathAfter {
			delete(r.paths, k)
			r.stats.StalePathsPruned++
		}
	}
}

// SetEvidenceHold turns the evidence-based TCP hold on or off.
func (r *Receiver) SetEvidenceHold(on bool) { r.evidenceHold = on }

// SetShortStriped advertises the 16-byte striped header to the peer. Receivers always accept it.
func (r *Receiver) SetShortStriped(on bool) { r.shortStriped = on }

func (r *Receiver) shortStripedTo(p *receivePath) bool {
	return r.shortStriped && p != nil && p.shortPeer
}

// SetPolicySeed sets the startup budget seed as a fraction of each path's policy rate (0 = off, 0.5 recommended).
func (r *Receiver) SetPolicySeed(frac float64) { r.policySeed = frac }

// expandStripedShort rebuilds the 24-byte Striped payload (flow, number, epoch, packet) from a StripedShort one
// (flow, epoch32, number32, packet).
func expandStripedShort(payload []byte) ([]byte, bool) {
	if len(payload) < 16 {
		return nil, false
	}
	full := make([]byte, 24+len(payload)-16)
	copy(full, payload[:8])
	binary.BigEndian.PutUint64(full[8:], uint64(binary.BigEndian.Uint32(payload[12:16])))
	binary.BigEndian.PutUint64(full[16:], uint64(binary.BigEndian.Uint32(payload[8:12])))
	copy(full[24:], payload[16:])
	return full, true
}
