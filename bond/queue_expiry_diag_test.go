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
