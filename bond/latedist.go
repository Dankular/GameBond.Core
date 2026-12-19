package bond

import "sync/atomic"

// lateDist is a diagnostic histogram of how many numbers behind the cursor each late packet arrives
// (index 1,2,3 exact; 4: 4-7; 5: 8-15; 6: 16-63; 7: 64+). Read it with LateDistSnapshot.
var lateDist [8]atomic.Uint64

func noteLateDist(d uint64) {
	i := 7
	switch {
	case d <= 3:
		i = int(d)
	case d <= 7:
		i = 4
	case d <= 15:
		i = 5
	case d <= 63:
		i = 6
	}
	lateDist[i].Add(1)
}

// LateDistSnapshot returns the late-distance histogram.
func LateDistSnapshot() [8]uint64 {
	var o [8]uint64
	for i := range o {
		o[i] = lateDist[i].Load()
	}
	return o
}
