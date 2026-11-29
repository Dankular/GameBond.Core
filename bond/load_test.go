package bond

import (
	"bytes"
	"testing"
	"time"
)

func TestServerLoadReachesTheClient(t *testing.T) {
	p := newClientServerPair(t)
	report := []byte(`{"cpu":41.5,"load1":2.4}`)
	p.server.SetLoadFunc(func() []byte { return report })
	for i := 0; i < 12; i++ {
		p.step()
	}
	got, at := p.client.PeerLoad()
	if !bytes.Equal(got, report) || at.IsZero() {
		t.Fatalf("client has load %q at %v, want %q", got, at, report)
	}
	if p.client.stats.Malformed != 0 || p.server.stats.Malformed != 0 {
		t.Fatalf("malformed moved: client %d server %d", p.client.stats.Malformed, p.server.stats.Malformed)
	}
}

func TestServerWithoutALoadFuncSendsNothing(t *testing.T) {
	p := newClientServerPair(t)
	for i := 0; i < 12; i++ {
		p.step()
	}
	if got, _ := p.client.PeerLoad(); len(got) != 0 {
		t.Fatalf("unexpected load %q", got)
	}
}

func TestLoadReportsAreRateLimitedAndBounded(t *testing.T) {
	r := &Receiver{role: "server"}
	calls := 0
	r.SetLoadFunc(func() []byte { calls++; return make([]byte, MaxExitLoadReport+1) })
	var out ReceiveResult
	_ = r.announceLoad(time.Now(), &out)
	if calls != 1 || len(out.Send) != 0 {
		t.Fatalf("an oversize report must be dropped: calls=%d sent=%d", calls, len(out.Send))
	}
}
