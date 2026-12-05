package exitops

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// CleanupReport is what a cleanup found (and, with Apply, removed).
type CleanupReport struct {
	Workdir string
	Files   []string
	Review  []string // role-*.json configs: listed for a human, never deleted
	Keep    []string
	Images  []string
	Archive string
	Applied bool
}

// Cleanup removes stale configs, env backups, stray binaries and unused images from an exit host, as
// tools/exit-cleanup.py did. Without apply it only reports. With apply it first archives every file it will delete
// into /root/gb-archive-<time>.tgz. It never touches live files or the running image.
func Cleanup(ctx context.Context, h Host, apply bool, now time.Time) (CleanupReport, error) {
	var r CleanupReport
	run := func(cmd string) string {
		out, _ := h.Run(ctx, cmd, nil, 60*time.Second)
		return strings.TrimSpace(string(out))
	}
	live := strings.Fields(run(`docker ps --format '{{.Names}}' | grep -E 'gamebond-(exit|native)'`))
	if len(live) > 0 {
		r.Workdir = run(fmt.Sprintf(`docker inspect %s --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}'`, shq(live[0])))
	}
	type dir struct {
		path   string
		inWork bool
	}
	var dirs []dir
	if r.Workdir != "" {
		for _, s := range []string{"", "/configs", "/secrets", "/secrets/backbone"} {
			dirs = append(dirs, dir{r.Workdir + s, true})
		}
	}
	for _, d := range []string{"/usr/local/bin", "/usr/local/sbin", "/etc/systemd/system"} {
		dirs = append(dirs, dir{d, false})
	}
	for _, d := range dirs {
		for _, f := range strings.Fields(run("find " + shq(d.path) + " -maxdepth 1 -type f 2>/dev/null | sort")) {
			if IsStale(f[strings.LastIndex(f, "/")+1:], d.inWork) {
				r.Files = append(r.Files, f)
			}
		}
	}
	if r.Workdir != "" {
		r.Review = strings.Fields(run("ls " + shq(r.Workdir) + "/configs/role-*.json 2>/dev/null"))
	}
	running := ""
	if len(live) > 0 {
		running = run(fmt.Sprintf(`docker inspect %s --format '{{.Config.Image}}'`, shq(live[0])))
	}
	var images []Image
	for _, l := range strings.Split(run(`docker images --format '{{.Repository}}:{{.Tag}} {{.CreatedAt}}' | grep gamebond`), "\n") {
		if f := strings.SplitN(strings.TrimSpace(l), " ", 2); len(f) == 2 {
			images = append(images, Image{Tag: f[0], Created: f[1]})
		}
	}
	r.Images = ImagesToRemove(images, running)
	r.Keep = []string{running}
	if !apply {
		return r, nil
	}
	if len(r.Files) > 0 {
		r.Archive = "/root/gb-archive-" + now.UTC().Format("20060102-150405") + ".tgz"
		quoted := make([]string, len(r.Files))
		for i, f := range r.Files {
			quoted[i] = shq(f)
		}
		args := strings.Join(quoted, " ")
		if _, err := h.Run(ctx, fmt.Sprintf("tar -czf %s %s && rm -f %s", shq(r.Archive), args, args), nil, 120*time.Second); err != nil {
			return r, fmt.Errorf("archive/remove failed (nothing is deleted unless the archive succeeded): %w", err)
		}
	}
	for _, t := range r.Images {
		_, _ = h.Run(ctx, "docker rmi "+shq(t), nil, 60*time.Second)
	}
	r.Applied = true
	return r, nil
}
