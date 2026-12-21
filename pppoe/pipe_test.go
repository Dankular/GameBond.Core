package pppoe

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pipeIO is one end of an in-memory Ethernet segment with an optional filter
// applied to frames written by this end.
type pipeIO struct {
	mac    [6]byte
	in     chan []byte
	peer   *pipeIO
	mu     sync.Mutex
	filter func(frame []byte) bool // false drops the frame
	closed atomic.Bool
	sent   atomic.Int64
}

func pipePair(a, b [6]byte) (*pipeIO, *pipeIO) {
	x := &pipeIO{mac: a, in: make(chan []byte, 4096)}
	y := &pipeIO{mac: b, in: make(chan []byte, 4096)}
	x.peer, y.peer = y, x
	return x, y
}

func (p *pipeIO) MAC() [6]byte { return p.mac }
func (p *pipeIO) Close() error { p.closed.Store(true); return nil }
func (p *pipeIO) setFilter(f func([]byte) bool) {
	p.mu.Lock()
	p.filter = f
	p.mu.Unlock()
}
func (p *pipeIO) Read(timeout time.Duration) ([]byte, error) {
	select {
	case f := <-p.in:
		return f, nil
	case <-time.After(timeout):
		return nil, nil
	}
}
func (p *pipeIO) Write(frame []byte) error {
	p.sent.Add(1)
	p.mu.Lock()
	f := p.filter
	p.mu.Unlock()
	if f != nil && !f(frame) {
		return nil
	}
	select {
	case p.peer.in <- append([]byte(nil), frame...):
	default:
	}
	return nil
}

var (
	macClient = [6]byte{0x02, 0, 0, 0, 0, 0x01}
	macServer = [6]byte{0x02, 0, 0, 0, 0, 0x02}
)

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// hub is a shared Ethernet segment: one concentrator port, many client ports.
// Frames to a unicast MAC go to that port; broadcast goes to everyone else.
type hub struct {
	mu    sync.Mutex
	ports map[[6]byte]*hubPort
	srv   *hubPort
}

type hubPort struct {
	h   *hub
	mac [6]byte
	in  chan []byte
}

func newHub(srv *pipeIO) *hub {
	h := &hub{ports: map[[6]byte]*hubPort{}}
	h.srv = &hubPort{h: h, mac: srv.mac, in: make(chan []byte, 4096)}
	h.ports[srv.mac] = h.srv
	return h
}
func (h *hub) serverIO() FrameIO { return h.srv }
func (h *hub) attach(mac [6]byte) FrameIO {
	p := &hubPort{h: h, mac: mac, in: make(chan []byte, 4096)}
	h.mu.Lock()
	h.ports[mac] = p
	h.mu.Unlock()
	return p
}
func (p *hubPort) MAC() [6]byte { return p.mac }
func (p *hubPort) Close() error { return nil }
func (p *hubPort) Read(timeout time.Duration) ([]byte, error) {
	select {
	case f := <-p.in:
		return f, nil
	case <-time.After(timeout):
		return nil, nil
	}
}
func (p *hubPort) Write(frame []byte) error {
	if len(frame) < 14 {
		return nil
	}
	var dst [6]byte
	copy(dst[:], frame[:6])
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	for mac, q := range p.h.ports {
		if q == p || (dst != Broadcast && dst != mac) {
			continue
		}
		select {
		case q.in <- append([]byte(nil), frame...):
		default:
		}
	}
	return nil
}
