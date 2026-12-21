package pppoe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// UDPNet is a minimal userspace IPv4 endpoint on a PPPoE session: UDP sockets
// plus ICMP echo replies. Sockets survive reconnects; the source address follows
// the current lease. IP fragments are dropped (the session MTU is respected on
// send, and the peer is expected to send with DF).
type UDPNet struct {
	c      *Client
	mu     sync.Mutex
	socks  map[uint16]*UDPConn
	nextEp uint16
	id     atomic.Uint32

	Dropped atomic.Uint64 // received packets nobody could use
}

// NewUDPNet starts reading the client's packets until ctx ends.
func NewUDPNet(ctx context.Context, c *Client) *UDPNet {
	n := &UDPNet{c: c, socks: map[uint16]*UDPConn{}, nextEp: 49152}
	go n.loop(ctx)
	return n
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func udpChecksum(src, dst netip.Addr, seg []byte) uint16 {
	var ph [12]byte
	s, d := src.As4(), dst.As4()
	copy(ph[0:4], s[:])
	copy(ph[4:8], d[:])
	ph[9] = 17
	binary.BigEndian.PutUint16(ph[10:], uint16(len(seg)))
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(ph[:])
	add(seg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if c := ^uint16(sum); c != 0 {
		return c
	}
	return 0xffff
}

func (n *UDPNet) loop(ctx context.Context) {
	for {
		pkt, err := n.c.ReadPacket(ctx)
		if err != nil {
			n.closeAll()
			return
		}
		n.input(pkt)
	}
}

func (n *UDPNet) closeAll() {
	n.mu.Lock()
	for _, s := range n.socks {
		s.closeLocked()
	}
	n.mu.Unlock()
}

func (n *UDPNet) input(p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		n.Dropped.Add(1)
		return
	}
	ihl := int(p[0]&0x0f) * 4
	tot := int(binary.BigEndian.Uint16(p[2:4]))
	if ihl < 20 || tot < ihl || tot > len(p) || ipChecksum(p[:ihl]) != 0 {
		n.Dropped.Add(1)
		return
	}
	if binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 { // fragment
		n.Dropped.Add(1)
		return
	}
	src, dst := netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	body := p[ihl:tot]
	switch p[9] {
	case 17:
		if len(body) < 8 {
			n.Dropped.Add(1)
			return
		}
		ul := int(binary.BigEndian.Uint16(body[4:6]))
		if ul < 8 || ul > len(body) {
			n.Dropped.Add(1)
			return
		}
		if binary.BigEndian.Uint16(body[6:8]) != 0 && ipChecksumUDP(src, dst, body[:ul]) != 0 {
			n.Dropped.Add(1)
			return
		}
		port := binary.BigEndian.Uint16(body[2:4])
		n.mu.Lock()
		s := n.socks[port]
		n.mu.Unlock()
		if s == nil {
			n.Dropped.Add(1)
			return
		}
		s.deliver(append([]byte(nil), body[8:ul]...), netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[0:2])))
	case 1:
		if len(body) >= 8 && body[0] == 8 && ipChecksum(body) == 0 { // echo request
			rep := append([]byte(nil), body...)
			rep[0], rep[2], rep[3] = 0, 0, 0
			binary.BigEndian.PutUint16(rep[2:], ipChecksum(rep))
			_ = n.sendIP(dst, src, 1, rep)
		}
	default:
		n.Dropped.Add(1)
	}
}

// ipChecksumUDP verifies a UDP checksum by summing pseudo header and segment
// (result 0 means valid).
func ipChecksumUDP(src, dst netip.Addr, seg []byte) uint16 {
	var ph [12]byte
	s, d := src.As4(), dst.As4()
	copy(ph[0:4], s[:])
	copy(ph[4:8], d[:])
	ph[9] = 17
	binary.BigEndian.PutUint16(ph[10:], uint16(len(seg)))
	return ipChecksum(append(ph[:], seg...))
}

func (n *UDPNet) sendIP(src, dst netip.Addr, proto byte, payload []byte) error {
	return n.c.WritePacket(n.buildIP(src, dst, proto, payload))
}

func (n *UDPNet) buildIP(src, dst netip.Addr, proto byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:], uint16(n.id.Add(1)))
	binary.BigEndian.PutUint16(pkt[6:], 0x4000) // DF
	pkt[8], pkt[9] = 64, proto
	s, d := src.As4(), dst.As4()
	copy(pkt[12:], s[:])
	copy(pkt[16:], d[:])
	binary.BigEndian.PutUint16(pkt[10:], ipChecksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

// ListenUDP opens a socket on port (0 picks an ephemeral port).
func (n *UDPNet) ListenUDP(port uint16) (*UDPConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if port == 0 {
		for i := 0; i < 16384; i++ {
			p := n.nextEp
			n.nextEp++
			if n.nextEp == 0 {
				n.nextEp = 49152
			}
			if p >= 49152 && n.socks[p] == nil {
				port = p
				break
			}
		}
		if port == 0 {
			return nil, errors.New("pppoe: no free port")
		}
	} else if n.socks[port] != nil {
		return nil, errors.New("pppoe: port in use")
	}
	s := &UDPConn{n: n, port: port, q: make(chan udpMsg, 512), done: make(chan struct{})}
	n.socks[port] = s
	return s, nil
}

type udpMsg struct {
	data []byte
	from netip.AddrPort
}

// UDPConn is a userspace UDP socket with the same read/write shape the bonding
// client uses on *net.UDPConn.
type UDPConn struct {
	n    *UDPNet
	port uint16
	q    chan udpMsg
	done chan struct{}

	mu       sync.Mutex
	closed   bool
	deadline time.Time
}

func (u *UDPConn) deliver(b []byte, from netip.AddrPort) {
	select {
	case u.q <- udpMsg{b, from}:
	default:
		u.n.Dropped.Add(1)
	}
}

// LocalAddr is the socket's current address (the lease address once up).
func (u *UDPConn) LocalAddr() net.Addr {
	_, l := u.n.c.State()
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(l.Local, u.port))
}

// ReadFromUDPAddrPort blocks for the next datagram.
func (u *UDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	u.mu.Lock()
	dl := u.deadline
	u.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case m := <-u.q:
		return copy(b, m.data), m.from, nil
	case <-u.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-timer:
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	}
}

// WriteToUDPAddrPort sends one datagram. It fails with ErrNotUp while the
// session is down and ErrTooBig when it would not fit the session MTU.
func (u *UDPConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	select {
	case <-u.done:
		return 0, net.ErrClosed
	default:
	}
	_, l := u.n.c.State()
	if !l.IPv4 || !l.Local.Is4() || !to.Addr().Is4() {
		return 0, ErrNotUp
	}
	seg := make([]byte, 8+len(b))
	binary.BigEndian.PutUint16(seg[0:], u.port)
	binary.BigEndian.PutUint16(seg[2:], to.Port())
	binary.BigEndian.PutUint16(seg[4:], uint16(len(seg)))
	copy(seg[8:], b)
	binary.BigEndian.PutUint16(seg[6:], udpChecksum(l.Local, to.Addr(), seg))
	if err := u.n.sendIP(l.Local, to.Addr(), 17, seg); err != nil {
		return 0, err
	}
	return len(b), nil
}

// SetReadDeadline sets the deadline for blocked and future reads.
func (u *UDPConn) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	u.deadline = t
	u.mu.Unlock()
	return nil
}

func (u *UDPConn) closeLocked() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		close(u.done)
	}
}

// Close releases the port.
func (u *UDPConn) Close() error {
	u.n.mu.Lock()
	if u.n.socks[u.port] == u {
		delete(u.n.socks, u.port)
	}
	u.n.mu.Unlock()
	u.closeLocked()
	return nil
}

// DFEnforced reports that every datagram leaves with don't-fragment set.
func (u *UDPConn) DFEnforced() bool { return true }
