package exitops

import (
	"regexp"
	"sort"
	"strings"
)

// staleName matches the leftovers deploys and hand fixes leave behind. It never matches a live compose file, the live
// config, deploy.env or secrets, by name.
var staleName = regexp.MustCompile(`(\.bak($|[-.])|\.pre[-.]|\.prev$|\.old$|\.orig$|\.new$|\.broken|\.failed|-broken-|deploy-broken|passthrough-by|before-|\.gbtmp$|\.tmp$)`)

var gbName = regexp.MustCompile(`gb|gamebond`)

// IsStale reports whether a file name in dir is removable. Inside the exit's work directory any stale-looking name
// qualifies; in shared system directories (/usr/local/bin, /etc/systemd/system) only names that mention gb/gamebond.
func IsStale(name string, inWorkdir bool) bool {
	return staleName.MatchString(name) && (inWorkdir || gbName.MatchString(name))
}

// Image is a local docker image.
type Image struct {
	Tag     string
	Created string // sortable, newest last when sorted ascending
}

// ImagesToRemove keeps the running image and the newest other one (the rollback target) and returns the rest.
func ImagesToRemove(images []Image, running string) []string {
	sorted := append([]Image(nil), images...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Created > sorted[j].Created })
	keep := map[string]bool{running: true}
	for _, im := range sorted {
		if !keep[im.Tag] && len(keep) < 2 {
			keep[im.Tag] = true
		}
	}
	var drop []string
	for _, im := range sorted {
		if !keep[im.Tag] && strings.Contains(im.Tag, "gamebond") {
			drop = append(drop, im.Tag)
		}
	}
	return drop
}
