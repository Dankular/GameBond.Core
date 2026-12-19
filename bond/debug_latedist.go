package bond

import (
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

// TEMPORARY diagnostics: histogram of how many numbers behind the cursor each late packet arrives.
var lateDist [10]atomic.Uint64 // [1],[2],[3],[4-7],[8-15],[16-63],[64+] ...

func DebugLateDist(d uint64) {
	i := 0
	switch {
	case d <= 3:
		i = int(d)
	case d <= 7:
		i = 4
	case d <= 15:
		i = 5
	case d <= 63:
		i = 6
	default:
		i = 7
	}
	lateDist[i].Add(1)
}

func DebugLateDistSnapshot() [10]uint64 {
	var o [10]uint64
	for i := range o {
		o[i] = lateDist[i].Load()
	}
	return o
}

// DebugTCPHold is a TEMPORARY experiment knob: when >0, TCP holds a hole this long instead of first-arrival delivery.
var DebugTCPHold time.Duration

func init() {
	if v, err := strconv.ParseFloat(os.Getenv("GB_TCPHOLD_MS"), 64); err == nil && v > 0 {
		DebugTCPHold = time.Duration(v * float64(time.Millisecond))
	}
}

var DebugTCPAuto = os.Getenv("GB_TCPHOLD_MS") == "auto"
var DebugLastHoldMS atomic.Uint64 // microseconds
