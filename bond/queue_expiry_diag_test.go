package bond

import (
	"testing"
	"time"
)

// An expired bulk packet records how long it sat and whether a send was ever attempted; a long gap between pump
// calls is counted so a pump that is not running can be told apart from a pacer that is holding packets back.
func TestBulkExpiryRecordsWaitAndPumpGap(t *testing.T) {
	f, s, _ := senderFixture(t, 1)
	q, _ := NewTransmitQueue(s, 8, 11200)
	q.Pump(f.now, func(Datagram) error { return nil }) // first call: no gap yet
	expires := f.now.Add(200 * time.Millisecond)
	if !q.Enqueue(QueuedPacket{Payload: []byte("bulk"), Flow: "b", Expires: expires}) {
		t.Fatal("admission failed")
	}
	q.Pump(expires.Add(time.Millisecond), func(Datagram) error { return nil })
	st := q.Stats()
	if st.ExpiredBulk != 1 || st.ExpiredBulkUntried != 1 {
		t.Fatal("expiry not classified as untried", st)
	}
	if st.PumpGapOver50ms != 1 || st.ExpiredBulkAfterGap != 1 || st.PumpGapMaxMS < 200 {
		t.Fatal("pump gap not recorded", st)
	}
	if st.ExpiredBulkWaitMaxMS < 200 || st.ExpiredBulkWaitSumMS < 200 {
		t.Fatal("wait not recorded", st)
	}
}

// Expired packets are counted by class tag and by flow, so a periodic burst can be traced to its sender.
func TestExpiredPacketsAreCountedByTagAndFlow(t *testing.T) {
	f, s, _ := senderFixture(t, 1)
	q, _ := NewTransmitQueue(s, 64, 64*1400)
	q.Pump(f.now, func(Datagram) error { return nil })
	expires := f.now.Add(10 * time.Millisecond)
	for i := 0; i < 3; i++ {
		q.Enqueue(QueuedPacket{Payload: []byte("a"), Flow: "udp a", Tag: 7, Expires: expires})
	}
	q.Enqueue(QueuedPacket{Payload: []byte("b"), Flow: "udp b", Tag: 9, Expires: expires})
	q.Pump(expires.Add(time.Millisecond), func(Datagram) error { return nil })
	st := q.Stats()
	if st.Expired != 4 || st.ExpiredByTag[7] != 3 || st.ExpiredByTag[9] != 1 {
		t.Fatal("tags not counted", st.Expired, st.ExpiredByTag[7], st.ExpiredByTag[9])
	}
	got := map[string]uint64{}
	for _, e := range st.ExpiredFlows {
		if e.Count > 0 {
			got[e.Flow] = e.Count
		}
	}
	if got["udp a"] != 3 || got["udp b"] != 1 {
		t.Fatal("flows not counted", got)
	}
}
