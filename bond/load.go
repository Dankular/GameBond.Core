package bond

import "time"

// MaxExitLoadReport bounds one load report; it must fit a datagram next to the frame overhead.
const MaxExitLoadReport = 256

// ExitLoadEvery is how often a server announces its load to a client on each ready path.
const ExitLoadEvery = 2 * time.Second

// SetLoadFunc (server) supplies the host load report to announce to clients: a small JSON document
// the server builds (CPU, load average, scheduler pressure, UDP drops). The bond layer carries it
// without looking inside, so the server can add fields without a protocol change.
func (r *Receiver) SetLoadFunc(f func() []byte) { r.loadFn = f }

// PeerLoad is the server's last load report (client side) and when it arrived. The report is empty
// until the server has sent one (a server built before this frame never does).
func (r *Receiver) PeerLoad() ([]byte, time.Time) {
	return append([]byte(nil), r.peerLoad...), r.peerLoadAt
}

func (r *Receiver) announceLoad(now time.Time, out *ReceiveResult) error {
	if r.role != "server" || r.loadFn == nil || now.Sub(r.lastLoad) < ExitLoadEvery {
		return nil
	}
	report := r.loadFn()
	if len(report) == 0 || len(report) > MaxExitLoadReport {
		return nil
	}
	r.lastLoad = now
	for _, p := range r.paths {
		if p.ready && now.Sub(p.last) < 3*time.Second {
			if err := r.write(ExitLoad, report, p.local, p.endpoint, out); err != nil {
				return err
			}
		}
	}
	return nil
}
