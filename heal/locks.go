package heal

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FileLocks are deploy locks kept as files in Dir: "lock-<name>" holds the unix time (seconds, may be fractional) it
// was taken, and "lock-all" covers every component. A lock expires TTL after it was taken, so a deploy that dies
// without releasing it cannot disable repair forever. The format is the one the exit-recovery watchdog already used,
// so a deploy script that writes it keeps working.
type FileLocks struct {
	Dir string
	TTL time.Duration
}

// Active reports whether a lock for name, or for everything, is held at now.
func (l FileLocks) Active(name string, now time.Time) bool {
	for _, who := range []string{name, "all"} {
		raw, err := os.ReadFile(filepath.Join(l.Dir, "lock-"+who))
		if err != nil {
			continue
		}
		sec, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if err != nil {
			continue
		}
		taken := time.Unix(0, int64(sec*1e9))
		if now.Sub(taken) < l.TTL {
			return true
		}
	}
	return false
}

// Take holds the lock for name ("all" for everything).
func (l FileLocks) Take(name string, now time.Time) error {
	if err := os.MkdirAll(l.Dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.Dir, "lock-"+name), []byte(fmt.Sprintf("%.3f", float64(now.UnixNano())/1e9)), 0o644)
}

// Release drops the lock for name; releasing a lock that is not held is not an error.
func (l FileLocks) Release(name string) error {
	if err := os.Remove(filepath.Join(l.Dir, "lock-"+name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
