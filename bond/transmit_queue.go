package bond

import (
	"container/list"
	"errors"
	"time"
)

type QueuedPacket struct {
	Payload             []byte
	Flow                string
	Priority, Replicate bool
	Expires             time.Time
	Tag                 byte
	ClassCapacity       int
	queuedAt            time.Time // set on admission; measures queue residency
	held                bool      // a send was attempted and deferred by pacing or the window
	fqBucket            uint16    // salted RFC 8290 flow-queue bucket assigned at admission
}
type TransmitQueueStats struct {
	Admitted, Completed, Expired, Rejected, EvictedBulk uint64
	PeerResetDropped                                    uint64
	// ExpiredPriority and ExpiredBulk split Expired by queue: packets that outlived
	// their class's max age before they could be sent.
	ExpiredPriority, ExpiredBulk uint64
	MTUDropped                   uint64
	// PriorityWaitMaxMS and the over-counters report how long urgent packets
	// sat in the queue before being written (0 means released immediately).
	PumpCalls, ExpiredInWait, PrioritySent, PriorityWaitOver1ms, PriorityWaitOver5ms uint64
	PriorityWaitMaxMS                                                                float64
	QueuedPackets, QueuedBytes, PeakPackets                                          int
	// Expiry diagnosis: why bulk packets aged out. WaitSum/Max are the time an expired bulk packet
	// sat queued; AllDown counts expiries while every line was BFD-down; Untried counts expiries of
	// packets no send was ever attempted for (the pump did not reach them, or nothing was ready).
	// PumpGap* measure the time between Pump calls while bulk was queued.
	ExpiredBulkWaitSumMS, ExpiredBulkWaitMaxMS float64
	ExpiredBulkAllDown, ExpiredBulkUntried     uint64
	PumpGapMaxMS                               float64
	PumpGapOver50ms, PumpGapOver250ms          uint64
	ExpiredBulkAfterGap                        uint64 // expiries in a Pump call that followed a gap over 50 ms
	// ExpiredByTag splits Expired by the packet's class tag; ExpiredFlows names the flows that lost the most (a bounded
	// table: when it is full the flow with the fewest expiries makes room, so a heavy flow is never forgotten).
	ExpiredByTag [64]uint64
	ExpiredFlows [expiredFlowSlots]ExpiredFlow
}

const expiredFlowSlots = 16

// ExpiredFlow is one flow's expiry count and the shortest and longest time its expired packets sat queued.
type ExpiredFlow struct {
	Flow                 string
	Count                uint64
	Priority             bool
	MinWaitMS, MaxWaitMS float64
}

// noteExpired records one expired packet by tag and flow.
func (q *TransmitQueue) noteExpired(p QueuedPacket, now time.Time) {
	if p.Tag < 64 {
		q.stats.ExpiredByTag[p.Tag]++
	}
	wait := 0.0
	if !p.queuedAt.IsZero() {
		wait = float64(now.Sub(p.queuedAt)) / float64(time.Millisecond)
	}
	free, lowest := -1, 0
	for i := range q.stats.ExpiredFlows {
		e := &q.stats.ExpiredFlows[i]
		if e.Count == 0 {
			if free < 0 {
				free = i
			}
			continue
		}
		if e.Flow == p.Flow && e.Priority == p.Priority {
			e.Count++
			e.MinWaitMS, e.MaxWaitMS = min(e.MinWaitMS, wait), max(e.MaxWaitMS, wait)
			return
		}
		if e.Count < q.stats.ExpiredFlows[lowest].Count || q.stats.ExpiredFlows[lowest].Count == 0 {
			lowest = i
		}
	}
	slot := free
	if slot < 0 {
		slot = lowest
	}
	q.stats.ExpiredFlows[slot] = ExpiredFlow{Flow: p.Flow, Count: 1, Priority: p.Priority, MinWaitMS: wait, MaxWaitMS: wait}
}

// TransmitQueue keeps urgent and bulk admission separate and bounds memory.
// Pump never waits for a pacing slot, so the actor can service UDP/TUN events.
type TransmitQueue struct {
	sender              *Sender
	priority            list.List
	bulk                fairQueue
	capacity, byteLimit int
	stats               TransmitQueueStats
	peer                [16]byte
	hasPeer             bool
	classes             [64]int
	qos                 *AdaptiveQoS
	lastPump            time.Time
}

func NewTransmitQueue(sender *Sender, capacity, byteLimit int) (*TransmitQueue, error) {
	if sender == nil || capacity < 1 || byteLimit < sender.r.mtu {
		return nil, ErrFrame
	}
	return &TransmitQueue{sender: sender, capacity: capacity, byteLimit: byteLimit}, nil
}
func (q *TransmitQueue) Stats() TransmitQueueStats { return q.stats }
func (q *TransmitQueue) SetQoS(qos *AdaptiveQoS)   { q.qos = qos }
func (q *TransmitQueue) syncPeer() {
	q.sender.syncPeer()
	if q.sender.hasPeer && (!q.hasPeer || q.peer != q.sender.peer) {
		q.stats.PeerResetDropped += uint64(q.priority.Len() + q.bulk.Len())
		q.priority.Init()
		q.bulk.Reset()
		q.stats.QueuedPackets = 0
		q.stats.QueuedBytes = 0
		q.classes = [64]int{}
		q.peer = q.sender.peer
		q.hasPeer = true
	}
}
func (q *TransmitQueue) release(p QueuedPacket) {
	q.stats.QueuedPackets--
	q.stats.QueuedBytes -= len(p.Payload)
	q.classes[p.Tag]--
}
func (q *TransmitQueue) remove(queue *list.List) QueuedPacket {
	e := queue.Front()
	p := e.Value.(QueuedPacket)
	queue.Remove(e)
	q.release(p)
	return p
}
func (q *TransmitQueue) popBulk() QueuedPacket {
	p := q.bulk.Pop()
	q.release(p)
	return p
}

// bulkClassFloor is the minimum per-class packet limit for bulk traffic.
// bulkClassFloor is sized to what MaxAge (1 s) can hold at line rate, so the age limit, not a packet count, bounds the
// delay. At 2048 a 16-flow start overflowed it in two seconds and the 1.7k rejections left TCP crawling for five more.
const bulkClassFloor = 8192

func (q *TransmitQueue) Enqueue(packet QueuedPacket) bool {
	return q.EnqueueAt(packet, time.Now())
}

// EnqueueAt admits a packet at the caller's event time. Session uses this so
// queue sojourn and expiry share the same clock as Pump.
func (q *TransmitQueue) EnqueueAt(packet QueuedPacket, now time.Time) bool {
	q.syncPeer()
	if IsTCPControl(packet.Payload) {
		packet.Priority = true
		packet.ClassCapacity = 0
	}
	if len(packet.Payload)+Overhead+24 > q.sender.r.mtu {
		q.sender.refuseOversize(len(packet.Payload) + Overhead + 24)
	}
	if packet.Tag > 63 || packet.ClassCapacity < 0 || packet.Expires.IsZero() || len(packet.Flow) > 512 || len(packet.Payload)+Overhead+24 > q.sender.r.mtu || len(packet.Payload) > q.byteLimit {
		q.stats.Rejected++
		return false
	}
	// Bulk traffic gets a deeper class limit than the 256-packet policy default: a TCP
	// burst arriving at line rate faster than the paced uplink drains would otherwise be
	// rejected, which makes the sender collapse. Delay is still bounded by MaxAge.
	if limit := packet.ClassCapacity; limit > 0 && !packet.Priority && !packet.Replicate && limit < bulkClassFloor {
		packet.ClassCapacity = bulkClassFloor
	}
	if packet.ClassCapacity > 0 && q.classes[packet.Tag] >= packet.ClassCapacity {
		q.stats.Rejected++
		return false
	}
	if packet.Replicate || IsTCPControl(packet.Payload) {
		packet.Priority = true
	}
	for q.stats.QueuedPackets >= q.capacity || q.stats.QueuedBytes+len(packet.Payload) > q.byteLimit {
		dropped := q.bulk.EvictLargestBurst(64)
		if len(dropped) == 0 {
			q.stats.Rejected++
			return false
		}
		for _, p := range dropped {
			q.release(p)
			q.stats.EvictedBulk++
		}
	}
	packet.Payload = append([]byte(nil), packet.Payload...)
	packet.queuedAt = now
	if packet.Priority {
		q.priority.PushBack(packet)
	} else {
		q.bulk.Push(packet)
	}
	q.stats.Admitted++
	q.stats.QueuedPackets++
	q.stats.QueuedBytes += len(packet.Payload)
	q.classes[packet.Tag]++
	if q.stats.QueuedPackets > q.stats.PeakPackets {
		q.stats.PeakPackets = q.stats.QueuedPackets
	}
	return true
}

// Pump services bounded batches from both queues. Its return is the next bulk
// wakeup; Receive/Tick and newly admitted urgent traffic may wake it earlier.
func (q *TransmitQueue) Pump(now time.Time, writer DatagramWriter) (time.Time, error) {
	q.syncPeer()
	q.stats.PumpCalls++
	afterGap := false
	if !q.lastPump.IsZero() && q.bulk.Len() > 0 {
		gap := float64(now.Sub(q.lastPump)) / float64(time.Millisecond)
		if gap > q.stats.PumpGapMaxMS {
			q.stats.PumpGapMaxMS = gap
		}
		if gap > 50 {
			q.stats.PumpGapOver50ms++
			afterGap = true
		}
		if gap > 250 {
			q.stats.PumpGapOver250ms++
		}
	}
	q.lastPump = now
	if q.qos != nil {
		q.qos.Observe(q.sender, now)
	}
	due := now.Add(5 * time.Millisecond)
	for i := 0; i < 64 && q.priority.Len() > 0; i++ {
		p := q.priority.Front().Value.(QueuedPacket)
		if !now.Before(p.Expires) {
			q.remove(&q.priority)
			q.stats.Expired++
			q.stats.ExpiredPriority++
			q.noteExpired(p, now)
			continue
		}
		replicate := p.Replicate
		if q.qos != nil {
			replicate = q.qos.Replicate(p.Tag, len(p.Payload), replicate, now)
		}
		sent, err := q.sender.Urgent(p.Payload, replicate, now, writer)
		if errors.Is(err, ErrPathMTU) {
			q.remove(&q.priority)
			q.stats.MTUDropped++
			continue
		}
		if err != nil {
			return due, err
		}
		if sent == 0 {
			due = now.Add(time.Millisecond)
			break
		}
		q.remove(&q.priority)
		q.stats.Completed++
		q.stats.PrioritySent++
		if !p.queuedAt.IsZero() {
			ms := float64(now.Sub(p.queuedAt)) / float64(time.Millisecond)
			if ms > q.stats.PriorityWaitMaxMS {
				q.stats.PriorityWaitMaxMS = ms
			}
			if ms > 1 {
				q.stats.PriorityWaitOver1ms++
			}
			if ms > 5 {
				q.stats.PriorityWaitOver5ms++
			}
		}
	}
	if q.bulk.Len() > 0 {
		q.sender.ResumeBulk(now)
	}
	for i := 0; i < 64 && q.bulk.Len() > 0; i++ {
		p, _ := q.bulk.Peek()
		if !now.Before(p.Expires) {
			q.popBulk()
			q.stats.Expired++
			q.stats.ExpiredBulk++
			q.noteExpired(p, now)
			if p.held {
				q.stats.ExpiredInWait++ // aged out while pacing or the window held it back
			} else {
				q.stats.ExpiredBulkUntried++
			}
			if !p.queuedAt.IsZero() {
				ms := float64(now.Sub(p.queuedAt)) / float64(time.Millisecond)
				q.stats.ExpiredBulkWaitSumMS += ms
				if ms > q.stats.ExpiredBulkWaitMaxMS {
					q.stats.ExpiredBulkWaitMaxMS = ms
				}
			}
			if afterGap {
				q.stats.ExpiredBulkAfterGap++
			}
			if q.sender.everyLineDown() {
				q.stats.ExpiredBulkAllDown++
			}
			continue
		}
		q.sender.backlog = q.stats.QueuedPackets
		sent, next, err := q.sender.Bulk(p.Payload, p.Flow, now, writer)
		if err != nil {
			return due, err
		}
		if !sent {
			q.bulk.MarkHeld()
			if next.Before(due) {
				due = next
			}
			if p.Expires.Before(due) {
				due = p.Expires
			}
			break
		}
		q.popBulk()
		q.stats.Completed++
	}
	if q.priority.Len() > 0 || q.bulk.Len() > 0 { // Do not sleep through another ready batch.
		if q.bulk.Len() > 0 && q.sender.waitStart.IsZero() {
			due = now
		}
	} else {
		q.sender.waitStart = time.Time{}
		q.sender.waiters = nil
	}
	return due, nil
}
