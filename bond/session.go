package bond

import (
	"net/netip"
	"time"
)

type SessionOptions struct {
	// Version is the build id (git commit) reported to the client.
	Version string
	// GatewayProvisioning is the topology-owned role and client link profile
	// delivered in authenticated READY responses. It contains no lease data.
	GatewayProvisioning *GatewayProvisioning
	// State, when set, is polled for a word announced to clients ("updating").
	State func() string
	// Load, when set, is polled for the host load report sent to clients every few seconds (see load.go).
	Load     func() []byte
	MTU      int
	ClientIP netip.Addr
	// DeviceIPs are extra tunnel addresses (consoles behind a client LAN adapter)
	// accepted as sources and destinations besides ClientIP.
	// PriorityHostMax bounds game-priority device UDP (config priority_host_max_packet; 0 = tunnel MTU).
	PriorityHostMax          int
	DeviceIPs                []netip.Addr
	InitialRate, MaximumRate float64
	ReorderTimeout           time.Duration
	Policies                 map[byte]QueuePolicy
	GamePorts                []uint16
	QoS                      QoSSettings
	Redundant                bool
	// CompactFrames sends payload frames in the 30-byte wire form. Receivers always accept both forms.
	CompactFrames bool
	// Optional behaviours, all off by default like the Python server.
	LossTracking, PathMTUDiscovery, FailoverReplay bool
	// L2 carries Ethernet frames (a Data payload behind L2Marker) between the peers' bridged
	// ports. Off by default: with it off a marked payload fails the IPv4 parse like any junk.
	L2 bool
	// L2FrameMTU is the largest Ethernet frame carried (0 = DefaultL2FrameMTU). Larger frames are
	// dropped and counted, never fragmented or passed silently.
	L2FrameMTU                   int
	FlowPinning                  bool
	StripeAbove                  float64
	FastLaneAbove                float64 // heavy bulk rides the best line alone, parity as its reserve (fastlane.go); 0 = off
	ParityRowsMin, ParityRowsMax int
	ParityBothLines              bool // parity on the data line too, not only on the other one
	DelayControl, DelayAssertive bool
	ECN                          bool
	// LabMode disables adaptive loss protection and reorder smoothing so
	// virtual-link impairments remain visible to the application.
	LabMode bool

	// StrictDuplication holds a duplicated bulk packet until its second copy fits on another line, so no packet leaves on a
	// single line (a lone copy on the slower line arrives late and reads as loss to TCP). Off by default.
	StrictDuplication bool

	// EvidenceHold makes TCP wait behind a hole for its twin on the other line and release it as soon as every active
	// line has delivered past the missing number, instead of delivering on first arrival (which reads as loss to TCP
	// when a copy is lost). Needs two or more lines and duplication; off by default.
	EvidenceHold bool
	// PolicySeed starts each path budget at this fraction of its policy rate (0 = off).
	PolicySeed float64
	// RepairFastDup sends each repair request and resend twice (see Sender.SetRepairFastDup).
	RepairFastDup bool
	// ShortStriped advertises the 16-byte striped header; it is used once the peer advertises it too (receivers always accept it).
	ShortStriped bool
	// LineLog, when set, receives one text line per line transition and per stall of the process (see Receiver.SetLineLog).
	LineLog func(string)
}

func DefaultSessionOptions() SessionOptions {
	return SessionOptions{MTU: 1280, ClientIP: netip.MustParseAddr("10.77.0.2"), InitialRate: 1, MaximumRate: 100, ReorderTimeout: 30 * time.Millisecond, QoS: DefaultQoSSettings()}
}

type SessionStats struct {
	Malformed, IPv6Unsupported, MTUDrops, WrongSource, WrongDestination, OutboundPackets, OutboundBytes, InboundPackets, InboundBytes uint64
	// Layer 2 carriage: frames accepted, of which control (ARP, DHCP, ND, IGMP, LLDP, EAPOL, BPDU),
	// and frames refused for size or because carriage is off.
	L2Frames, L2Control, L2Oversize, L2Refused uint64
	// L2InboundData counts non-control frames the peer sent us (L2Frames also counts our own outbound frames).
	L2InboundData uint64
}
type Session struct {
	Receiver   *Receiver
	Sender     *Sender
	Transmit   *TransmitQueue
	Inject     *InjectionQueue
	classifier *Classifier
	qos        *AdaptiveQoS
	options    SessionOptions
	stats      SessionStats
	peer       [16]byte
	hasPeer    bool
	replEpoch  [16]byte
	replRev    uint64
}

func NewSession(key, session []byte, options SessionOptions) (*Session, error) {
	if options.MTU < 576 || options.MTU > 9000 || !options.ClientIP.Is4() {
		return nil, ErrFrame
	}
	codec, err := NewCodec(key, session, "server")
	if err != nil {
		return nil, err
	}
	// The datagram limit must admit the largest bridged Ethernet frame (plus its marker byte), or the
	// sender refuses every full-size frame with ErrFrame and TCP through the bridge stalls.
	limit := options.MTU
	if options.L2 {
		limit = max(limit, options.L2MTU()+1)
	}
	r, err := NewReceiver(codec, limit+Overhead+24)
	if err != nil {
		return nil, err
	}
	r.SetVersion(options.Version)
	r.SetLineLog(options.LineLog)
	r.SetStateFunc(options.State)
	r.SetLoadFunc(options.Load)
	if err := r.SetGatewayProvisioning(options.GatewayProvisioning); err != nil {
		return nil, err
	}
	if err = r.SetReorderTimeout(options.ReorderTimeout); err != nil {
		return nil, err
	}
	if err = r.SetPathMTUDiscovery(options.PathMTUDiscovery); err != nil {
		return nil, err
	}
	if options.ECN {
		if err = r.SetECN(0, true); err != nil {
			return nil, err
		}
	}
	sender, err := NewSender(r, options.InitialRate, options.MaximumRate)
	if err != nil {
		return nil, err
	}
	sender.EnableFailover(options.FailoverReplay)
	sender.SetFlowPinning(options.FlowPinning)
	sender.SetStripeAbove(options.StripeAbove)
	sender.SetFastLane(options.FastLaneAbove)
	sender.SetStrictDuplication(options.StrictDuplication)
	sender.SetRepairFastDup(options.RepairFastDup)
	sender.SetParityRows(options.ParityRowsMin, options.ParityRowsMax)
	sender.SetParityBothLines(options.ParityBothLines)
	sender.EnableLossTracking(options.LossTracking)
	sender.SetLabMode(options.LabMode)
	sender.SetCompactFrames(options.CompactFrames)
	if options.LabMode {
		r.SetLabMode(true)
	}
	r.SetEvidenceHold(options.EvidenceHold)
	r.SetPolicySeed(options.PolicySeed)
	r.SetShortStriped(options.ShortStriped)
	sender.EnableDelayControl(options.DelayControl)
	sender.SetDelayAssertive(options.DelayAssertive)
	classifier, err := NewClassifier(options.Policies, options.GamePorts, options.QoS)
	if err != nil {
		return nil, err
	}
	classifier.SetPriorityHosts(options.DeviceIPs)
	classifier.SetPriorityHostMax(options.PriorityHostMax)
	qos, err := NewAdaptiveQoS(options.QoS)
	if err != nil {
		return nil, err
	}
	transmit, _ := NewTransmitQueue(sender, 8192, 16*1024*1024)
	transmit.SetQoS(qos)
	inject, _ := NewInjectionQueue(4096, 4*1024*1024)
	sess := &Session{Receiver: r, Sender: sender, Transmit: transmit, Inject: inject, classifier: classifier, qos: qos, options: options}
	return sess, nil
}
func (s *Session) syncPeer() {
	if s.Receiver.handshake.hasPeer && (!s.hasPeer || s.peer != s.Receiver.handshake.peer) {
		s.peer = s.Receiver.handshake.peer
		s.hasPeer = true
		s.Transmit.syncPeer()
		s.Inject.Reset()
		s.classifier.Reset()
		s.qos.previous = make(map[qosKey]qualityCounters)
		s.qos.quality = nil
		s.qos.last = time.Time{}
		clear(s.qos.until)
		clear(s.qos.reasons)
	}
}
func (s *Session) classify(packet []byte, incoming bool, now time.Time) (Classification, bool) {
	if len(packet) > 0 && packet[0] == L2Marker {
		if !s.options.L2 {
			s.stats.L2Refused++
			return Classification{}, false
		}
		return s.classifyFrame(packet, incoming, now)
	}
	if len(packet) > s.options.MTU {
		s.stats.MTUDrops++
		return Classification{}, false
	}
	if len(packet) > 0 && packet[0]>>4 == 6 {
		s.stats.IPv6Unsupported++
		return Classification{}, false
	}
	p, err := ParseIPv4(packet)
	if err != nil {
		s.stats.Malformed++
		return Classification{}, false
	}
	if incoming && !s.ownsTunnelIP(p.Source) {
		s.stats.WrongSource++
		return Classification{}, false
	}
	if !incoming && !s.ownsTunnelIP(p.Destination) {
		s.stats.WrongDestination++
		return Classification{}, false
	}
	return s.classifier.Classify(p, now), true
}
func (s *Session) ownsTunnelIP(a [4]byte) bool {
	if a == s.options.ClientIP.As4() {
		return true
	}
	for _, d := range s.options.DeviceIPs {
		if d.As4() == a {
			return true
		}
	}
	return false
}
func queued(packet []byte, c Classification, now time.Time) QueuedPacket {
	flow := c.Info.QueueFlow
	if flow == "" {
		flow = c.Info.Flow
	}
	if flow == "" {
		flow = c.Info.FallbackFlow
	}
	return QueuedPacket{Payload: packet, Flow: flow, Priority: c.Policy.Priority, Replicate: c.Policy.Replicate, Expires: now.Add(time.Duration(c.Policy.MaxAgeMS * float64(time.Millisecond))), Tag: c.Tag, ClassCapacity: c.Policy.Capacity}
}
func (s *Session) process(result ReceiveResult, now time.Time, writer DatagramWriter) {
	s.syncPeer()
	s.Sender.Controls(result, now, writer)
	for _, packet := range result.Deliver {
		if c, ok := s.classify(packet, true, now); ok {
			s.stats.InboundPackets++
			s.stats.InboundBytes += uint64(len(packet))
			s.Inject.Enqueue(queued(packet, c, now))
		}
	}
}
func (s *Session) UDP(frame []byte, endpoint netip.AddrPort, now time.Time, writer DatagramWriter) error {
	result, err := s.Receiver.Receive(frame, endpoint, now)
	if err != nil {
		return err
	}
	s.process(result, now, writer)
	return nil
}

// UpdateGatewayProvisioning promotes or demotes this exit without restarting
// the bonded session. The topology controller is the source of truth and must
// supply a strictly newer revision; DHCP lease data is never transmitted.
func (s *Session) UpdateGatewayProvisioning(p *GatewayProvisioning, now time.Time, writer DatagramWriter) error {
	result, err := s.Receiver.UpdateGatewayProvisioning(p)
	if err != nil {
		return err
	}
	s.process(result, now, writer)
	return nil
}

// UDPWithOuterECN is UDP with the ECN codepoint observed on the outer IPv4
// header, enabling RFC 6040 decapsulation for data carried by this datagram.
func (s *Session) UDPWithOuterECN(frame []byte, endpoint netip.AddrPort, now time.Time, writer DatagramWriter, outerECN byte) error {
	result, err := s.Receiver.ReceiveViaECN(0, frame, endpoint, now, true, outerECN)
	if err != nil {
		return err
	}
	s.process(result, now, writer)
	return nil
}
func (s *Session) TUN(packet []byte, now time.Time) bool {
	s.syncPeer()
	c, ok := s.classify(packet, false, now)
	if !ok {
		return false
	}
	s.stats.OutboundPackets++
	s.stats.OutboundBytes += uint64(len(packet))
	p := queued(packet, c, now)
	// Duplication is the sender's default for every packet (see protectionLevel) and travels the normal paced,
	// CoDel-managed queue. Only the explicit redundant mode promotes a packet to the priority queue.
	if s.options.Redundant {
		p.Replicate = true
	}
	return s.Transmit.EnqueueAt(p, now)
}
func (s *Session) Pump(now time.Time, writer DatagramWriter, inject func([]byte) error) (time.Time, error) {
	result, err := s.Receiver.Tick(now)
	if err != nil {
		return now, err
	}
	s.process(result, now, writer)
	if err = s.Sender.Maintenance(now, writer); err != nil {
		return now, err
	}
	due, err := s.Transmit.Pump(now, writer)
	if err != nil {
		return due, err
	}
	if err = s.Inject.Drain(now, inject); err != nil {
		return due, err
	}
	return due, nil
}
func (s *Session) Stats(now time.Time) map[string]any {
	return map[string]any{"backend": "native_go", "packets": s.stats, "transport": map[string]any{"receive": s.Receiver.Stats(), "send": s.Sender.Stats(), "paths": s.Sender.Paths(now), "reorder": s.Receiver.ReorderStats(), "reorder_rebased_flows": s.Receiver.ReorderRebasedFlows()}, "queues": map[string]any{"transmit": s.Transmit.Stats(), "inject": s.Inject.Stats()}, "qos": s.qos.Stats(now), "profile_cache_entries": len(s.classifier.flows), "fragment_cache_entries": len(s.classifier.fragments)}
}
