package bond

import (
	"sync"
	"time"
)

// ReplicateBudget duplicates packets within a byte budget (first packet wins at the receiver). Zero value is off.
type ReplicateBudget struct {
	mu       sync.Mutex
	bytesPS  float64
	all      bool // unlimited: every packet is copied, no budget
	capacity float64
	tokens   float64
	at       time.Time
	copied   uint64
	limited  uint64
}

// Set enables the budget at mbps of extra copy bandwidth; 0 turns it off and a negative value (-1) copies every
// packet with no budget.
func (b *ReplicateBudget) Set(mbps float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.all = mbps < 0
	if mbps <= 0 {
		b.bytesPS = 0
		return
	}
	b.bytesPS = mbps * 125000
	b.capacity = b.bytesPS / 4
	if b.capacity < 3000 {
		b.capacity = 3000
	}
	b.tokens, b.at = b.capacity, time.Time{}
}

// Mark sets Replicate on p when the budget allows. Already replicated packets spend nothing.
func (b *ReplicateBudget) Mark(p *QueuedPacket, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.Replicate {
		return
	}
	if b.all {
		b.copied++
		p.Replicate = true
		return
	}
	if b.bytesPS <= 0 {
		return
	}
	if !b.at.IsZero() {
		b.tokens += now.Sub(b.at).Seconds() * b.bytesPS
		if b.tokens > b.capacity {
			b.tokens = b.capacity
		}
	}
	b.at = now
	cost := float64(len(p.Payload) + 128)
	if b.tokens < cost {
		b.limited++
		return
	}
	b.tokens -= cost
	b.copied++
	p.Replicate = true
}

// Stats returns packets duplicated and packets the budget refused.
func (b *ReplicateBudget) Stats() (copied, limited uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.copied, b.limited
}
