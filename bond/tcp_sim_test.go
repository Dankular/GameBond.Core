package bond

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"time"
)

// tcpSim is a small NewReno-style TCP sender and an in-order receiver for the simulation. It exists because the
// bond's behaviour on loss and reordering matters through the transport above it: a constant-rate pump keeps
// sending whatever happens, while TCP halves its window on one lost or late packet. Segments are 1000 bytes with
// their number in the first 8 bytes. Acknowledgements return after a fixed delay (the return path is not modelled).
type tcpSim struct {
	mss      int
	ackDelay time.Duration
	rto      time.Duration
	maxCwnd  float64

	// sender
	cwnd, ssthresh float64
	nextSeq, una   uint64
	retx           []uint64
	pending        []byte
	pendingSeq     uint64
	pendingRetx    bool
	hasPending     bool
	dupAcks        int
	inRecovery     bool
	recoveryPoint  uint64
	rtoAt          time.Time
	acks           []tcpAck

	// receiver
	rcvNext uint64
	ooo     map[uint64]bool

	// results
	goodputBytes       uint64
	fastRetx           uint64
	timeouts           uint64
	sentSegs, delivers uint64
	trace              func(string)
	t0                 time.Time
	cwndSum            float64
	cwndSamples        uint64
}

type tcpAck struct {
	at  time.Time
	ack uint64
}

// simTCPMaxCwnd is the receiver window in segments (a few hundred KB on a default Windows or Linux receiver).
// SIM_CWND overrides it for a diagnostic run.
var simTCPMaxCwnd = func() float64 {
	if v, err := strconv.ParseFloat(os.Getenv("SIM_CWND"), 64); err == nil && v > 0 {
		return v
	}
	return 400
}()

func newTCPSim() *tcpSim {
	return &tcpSim{mss: 1000, ackDelay: 20 * time.Millisecond, rto: 300 * time.Millisecond, maxCwnd: simTCPMaxCwnd,
		cwnd: 10, ssthresh: 1e9, ooo: map[uint64]bool{}}
}

func (s *tcpSim) process(now time.Time) {
	for len(s.acks) > 0 && !s.acks[0].at.After(now) {
		a := s.acks[0]
		s.acks = s.acks[1:]
		switch {
		case a.ack > s.una:
			acked := min(float64(a.ack-s.una), 2) // appropriate byte counting: a cumulative ack after a hole must not jump the window
			s.una = a.ack
			s.dupAcks = 0
			s.rtoAt = now.Add(s.rto)
			if s.inRecovery {
				if s.una >= s.recoveryPoint {
					s.inRecovery = false
				} else {
					s.retx = append(s.retx, s.una) // partial acknowledgement: the next hole
				}
			} else if s.cwnd < s.ssthresh {
				s.cwnd += acked
			} else {
				s.cwnd += acked / s.cwnd
			}
			if s.cwnd > s.maxCwnd {
				s.cwnd = s.maxCwnd
			}
		case a.ack == s.una && s.una < s.nextSeq:
			s.dupAcks++
			if s.dupAcks == 3 && !s.inRecovery {
				s.ssthresh = max(s.cwnd/2, 2)
				s.cwnd = s.ssthresh
				s.inRecovery, s.recoveryPoint = true, s.nextSeq
				s.retx = append(s.retx, s.una)
				s.fastRetx++
				if s.trace != nil {
					s.trace(fmt.Sprintf("%6.0fms FAST una=%d nextSeq=%d cwnd=%.0f", float64(now.Sub(s.t0).Milliseconds()), s.una, s.nextSeq, s.cwnd))
				}
			}
		}
	}
	if s.una < s.nextSeq && !s.rtoAt.IsZero() && !now.Before(s.rtoAt) {
		s.ssthresh = max(s.cwnd/2, 2)
		s.cwnd = 2
		s.inRecovery = false
		s.dupAcks = 0
		// Go back to the first unacknowledged segment and resend from there as the window reopens, as TCP does.
		s.retx = s.retx[:0]
		s.nextSeq = s.una
		s.hasPending = false
		s.rtoAt = now.Add(s.rto)
		s.timeouts++
		if s.trace != nil {
			s.trace(fmt.Sprintf("%6.0fms RTO una=%d nextSeq=%d cwnd=%.0f ssthresh=%.0f", float64(now.Sub(s.t0).Milliseconds()), s.una, s.nextSeq, s.cwnd, s.ssthresh))
		}
	}
}

func (s *tcpSim) Next(now time.Time) []byte {
	if s.t0.IsZero() {
		s.t0 = now
	}
	s.process(now)
	if s.hasPending {
		return s.pending
	}
	var seq uint64
	retx := false
	switch {
	case len(s.retx) > 0:
		seq, retx = s.retx[0], true
	case float64(s.nextSeq-s.una) < s.cwnd:
		seq = s.nextSeq
	default:
		return nil
	}
	s.pending = make([]byte, s.mss)
	binary.BigEndian.PutUint64(s.pending, seq)
	s.pendingSeq, s.pendingRetx, s.hasPending = seq, retx, true
	return s.pending
}

func (s *tcpSim) Sent(now time.Time) {
	if !s.hasPending {
		return
	}
	if s.pendingRetx {
		s.retx = s.retx[1:]
	} else {
		s.nextSeq++
	}
	if s.rtoAt.IsZero() || s.una+1 == s.nextSeq {
		s.rtoAt = now.Add(s.rto)
	}
	s.hasPending = false
	s.sentSegs++
	s.cwndSum += s.cwnd
	s.cwndSamples++
}

func (s *tcpSim) Deliver(at time.Time, p []byte) {
	if len(p) < 8 {
		return
	}
	seq := binary.BigEndian.Uint64(p)
	s.delivers++
	if seq == s.rcvNext {
		s.rcvNext++
		s.goodputBytes += uint64(s.mss)
		for s.ooo[s.rcvNext] {
			delete(s.ooo, s.rcvNext)
			s.rcvNext++
			s.goodputBytes += uint64(s.mss)
		}
	} else if seq > s.rcvNext {
		s.ooo[seq] = true
	}
	s.acks = append(s.acks, tcpAck{at: at.Add(s.ackDelay), ack: s.rcvNext})
}

func (s *tcpSim) NextEvent() time.Time {
	var next time.Time
	if len(s.acks) > 0 {
		next = s.acks[0].at
	}
	if !s.rtoAt.IsZero() && s.una < s.nextSeq && (next.IsZero() || s.rtoAt.Before(next)) {
		next = s.rtoAt
	}
	return next
}

func (s *tcpSim) goodputMbps(seconds float64) float64 {
	return float64(s.goodputBytes) * 8 / seconds / 1e6
}
func (s *tcpSim) meanCwnd() float64 {
	if s.cwndSamples == 0 {
		return 0
	}
	return s.cwndSum / float64(s.cwndSamples)
}
