package bond

import "time"

// Named line groups and backbone copies. Send-side only: nothing here is on the wire and
// the receiver (dedup, FEC, SACK, repair) is untouched. With no group configured every
// selector falls back to the role logic in eligibleWith, byte for byte.

// PathClass is a kind of traffic that can be bound to line groups.
type PathClass int

const (
	ClassGameplay PathClass = iota
	ClassBulk
	ClassParity
	classCount
)

type pathGroupCfg struct {
	groups     uint32 // bit n set: the slot belongs to group n (0..31)
	alwaysCopy bool
}

// groupConfig is the Sender's group, backbone-copy and per-path stripe state.
type groupConfig struct {
	class   [classCount]uint32
	paths   map[int]pathGroupCfg // by client slot (receivePath.local), so rebinds keep it
	anyCopy bool
	stripe  map[*receivePath]*stripeState
	set     []*receivePath
	setAt   time.Time
}

// SetClassGroups binds a traffic class to groups (bitmask); 0 restores role logic.
func (s *Sender) SetClassGroups(class PathClass, mask uint32) {
	if class >= 0 && class < classCount {
		s.grp.class[class] = mask
	}
	s.grp.setAt = time.Time{}
}

// SetPathGroups sets the group membership and the always-copy flag of an uplink slot. The
// config is keyed by slot, so a path that rebinds or joins late picks it up on its own.
func (s *Sender) SetPathGroups(local int, mask uint32, alwaysCopy bool) {
	if s.grp.paths == nil {
		s.grp.paths = make(map[int]pathGroupCfg)
	}
	if mask == 0 && !alwaysCopy {
		delete(s.grp.paths, local)
	} else {
		s.grp.paths[local] = pathGroupCfg{mask, alwaysCopy}
	}
	s.grp.anyCopy = false
	for _, c := range s.grp.paths {
		s.grp.anyCopy = s.grp.anyCopy || c.alwaysCopy
	}
	s.grp.setAt = time.Time{}
}

func (s *Sender) groupsActive() bool {
	if s.grp.anyCopy {
		return true
	}
	for _, m := range s.grp.class {
		if m != 0 {
			return true
		}
	}
	return false
}

// classMask is the groups a class may use; parity falls back to bulk's groups.
func (s *Sender) classMask(class PathClass) uint32 {
	m := s.grp.class[class]
	if m == 0 && class == ClassParity {
		m = s.grp.class[ClassBulk]
	}
	return m
}

// groupPaths is every live path in any group of mask.
func (s *Sender) groupPaths(mask uint32, now time.Time, skipDown bool) []*receivePath {
	var out []*receivePath
	for _, p := range s.r.paths {
		if s.grp.paths[p.local].groups&mask == 0 || !s.pathLive(p, now) || (skipDown && p.bfdDown()) {
			continue
		}
		if s.r.policyEnabled && (p.policy == nil || (s.r.role == "client" && !p.policyConfirmed)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (s *Sender) pathLive(p *receivePath, now time.Time) bool {
	return p.ready && now.Sub(p.last) < 3*time.Second && (p.policy == nil || (!p.policy.Blocked && p.policy.Role != Never))
}

// eligibleFor is the live paths a traffic class may use. If none of its group's lines is
// live it falls back to the role logic rather than blackholing the traffic.
func (s *Sender) eligibleFor(class PathClass, now time.Time, boost bool) []*receivePath {
	if mask := s.classMask(class); mask != 0 {
		if ps := s.groupPaths(mask, now, true); len(ps) > 0 {
			return ps
		}
		if ps := s.groupPaths(mask, now, false); len(ps) > 0 {
			return ps
		}
	}
	return s.eligible(now, boost)
}

// parityPaths is where parity and repair copies may go: parity groups, else bulk groups,
// else roles.
func (s *Sender) parityPaths(now time.Time) []*receivePath {
	return s.eligibleFor(ClassParity, now, true)
}

// other prefers a path BFD has not declared down, but only once groups or always-copy
// lines are configured; otherwise it is the legacy choice (a BFD-down path may be picked).
func (s *Sender) other(used *receivePath, paths []*receivePath, size int, now time.Time, ungated bool) *receivePath {
	if s.groupsActive() {
		var up []*receivePath
		for _, p := range paths {
			if !p.bfdDown() {
				up = append(up, p)
			}
		}
		if len(up) > 0 {
			if t := s.otherAny(used, up, size, now, ungated); t != nil {
				return t
			}
		}
	}
	return s.otherAny(used, paths, size, now, ungated)
}

// backboneCopies sends one extra copy of a bulk packet to every always-copy live path that
// is not the first-copy path or the chosen target. It searches every live path, not just
// the bulk class selection.
func (s *Sender) backboneCopies(f *sendFlow, number uint64, payload []byte, first, target *receivePath, now time.Time, writer DatagramWriter) {
	if !s.grp.anyCopy {
		return
	}
	for _, p := range s.r.paths {
		if p == first || p == target || !s.grp.paths[p.local].alwaysCopy || !s.pathLive(p, now) {
			continue
		}
		if s.copyTo(f, number, payload, p, now, writer) {
			s.stats.BackboneCopies++
		}
	}
}
