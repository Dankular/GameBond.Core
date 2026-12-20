package bond

import "fmt"

// MalformedKind says why a received datagram was refused, so a rising count can be traced to a cause and to the line it
// arrived on. The first group (Wire) is what damage or truncation in flight looks like: the frame never authenticated.
// Every later kind arrived intact (it passed authentication), so the fault is in what the peer sent or in this side's
// state, not on the wire.
type MalformedKind uint8

const (
	// MalformedShort: shorter than a frame header, so cut off in flight (or never a frame).
	MalformedShort MalformedKind = iota
	// MalformedLong: longer than any datagram can be.
	MalformedLong
	// MalformedMagic: does not start with "GB03".
	MalformedMagic
	// MalformedSession: carries another session id.
	MalformedSession
	// MalformedFrameKind: a frame kind this side does not know.
	MalformedFrameKind
	// MalformedAuth: the authentication tag failed, so bits changed in flight, or the key or prefix is wrong.
	MalformedAuth
	// MalformedCompact: a compact header that could not be expanded.
	MalformedCompact

	// Intact frames from here on.

	MalformedEndpoint     // no valid source address
	MalformedUnknownPeer  // from a path this client did not configure
	MalformedPayloadSize  // authenticated, but the payload length is wrong for its kind
	MalformedStripedShort // a short striped header that does not expand
	MalformedInner        // the tunnelled IP packet is unusable
	MalformedFECShort     // parity frame too short to hold its header
	MalformedFECHeader    // parity header names an impossible group, member set or row
	MalformedFECRows      // parity rows of one set disagree in length
	MalformedFECRebuild   // a parity rebuild produced an impossible packet length: rows and members do not belong together
	MalformedRole         // a control frame this role never receives
	MalformedPolicy       // link policy that does not decode or contradicts the one held
	MalformedProvisioning // gateway provisioning that does not decode
	MalformedAckNoPolicy  // a policy acknowledgement with no policy sent
	malformedKinds
)

// MalformedKinds is how many kinds there are, for sizing counter arrays.
const MalformedKinds = int(malformedKinds)

var malformedNames = [MalformedKinds]string{
	"truncated", "oversize", "bad_magic", "wrong_session", "unknown_frame_kind", "authentication_failed", "compact_expand",
	"no_source_address", "unconfigured_peer", "payload_size", "striped_short", "inner_packet",
	"fec_short", "fec_header", "fec_row_length", "fec_rebuild_invalid",
	"wrong_role", "policy", "provisioning", "ack_without_policy",
}

func (k MalformedKind) String() string {
	if int(k) < len(malformedNames) {
		return malformedNames[k]
	}
	return "unknown"
}

// DamagedInFlight reports whether the kind is what damage or truncation on the wire produces.
func (k MalformedKind) DamagedInFlight() bool { return k <= MalformedCompact }

// MalformedKindNames lists every kind in counter order.
func MalformedKindNames() []string { return append([]string(nil), malformedNames[:]...) }

// flaw records one refused datagram: its kind, the line it arrived on, and a sample of the first few and then every
// 256th frame of that kind. The legacy Malformed counters stay where they are; this is the full ledger beside them.
func (r *Receiver) flaw(kind MalformedKind, frame []byte) {
	if kind >= malformedKinds {
		return
	}
	r.stats.MalformedBy[kind]++
	if p := r.paths[r.cur]; p != nil {
		p.malformed[kind]++
	}
	n := r.stats.MalformedBy[kind]
	if n > 4 && n&255 != 0 {
		return
	}
	head := frame
	if len(head) > 24 {
		head = head[:24]
	}
	r.stats.MalformedSample[kind] = fmt.Sprintf("n=%d len=%d line=%d from=%s head=%x", n, len(frame), r.cur.Local, r.cur.Remote, head)
}

// frameFault says which header check refused a frame that Decode called invalid.
func frameFault(frame []byte, session []byte) MalformedKind {
	switch {
	case len(frame) < Overhead:
		return MalformedShort
	case len(frame) > 65507:
		return MalformedLong
	case string(frame[:4]) != "GB03":
		return MalformedMagic
	case string(frame[4:20]) != string(session):
		return MalformedSession
	default:
		return MalformedFrameKind
	}
}

// malformedCounts lists the nonzero counts of refused datagrams per kind for one path.
func (p *receivePath) malformedCounts() map[string]uint64 {
	var out map[string]uint64
	for k, n := range p.malformed {
		if n == 0 {
			continue
		}
		if out == nil {
			out = map[string]uint64{}
		}
		out[MalformedKind(k).String()] = n
	}
	return out
}
