// Package exitops holds the operational logic that used to live in tools/deploy-exits.ps1, tools/gb-role-arbiter.sh
// and tools/exit-cleanup.py, as library code with tests: the deploy safety flow (deploy lock, paused watchdogs, the
// live compose file set, restoring a dropped bridge block, rollback, re-applying the host forward), the role
// arbiter's takeover/handback decisions, and stale-file/image cleanup. The scripts become thin callers.
package exitops

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Host runs shell commands on one exit host.
type Host interface {
	Run(ctx context.Context, command string, stdin []byte, timeout time.Duration) ([]byte, error)
}

// LocalHost runs on this machine (the code running on the exit host itself).
type LocalHost struct{}

func (LocalHost) Run(ctx context.Context, command string, stdin []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// SSHHost runs over ssh.
type SSHHost struct {
	Dest string
	Args []string
}

func (h SSHHost) Run(ctx context.Context, command string, stdin []byte, timeout time.Duration) ([]byte, error) {
	var out []byte
	var err error
	// ssh exits 255 when the connection itself fails (sshd rate limiting a burst of connections, a network blip);
	// retry those with a growing pause. Commands run through here are idempotent.
	for attempt := 0; attempt < 4; attempt++ {
		var code int
		out, code, err = h.runOnce(ctx, command, stdin, timeout)
		if err == nil || code != 255 {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, err
		case <-time.After(time.Duration(attempt+1) * 4 * time.Second):
		}
	}
	return out, err
}

func (h SSHHost) runOnce(ctx context.Context, command string, stdin []byte, timeout time.Duration) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append([]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=8"}, h.Args...)
	cmd := exec.CommandContext(ctx, "ssh", append(args, h.Dest, command)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		code := -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return out.Bytes(), code, fmt.Errorf("ssh %s: %w: %s", h.Dest, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), 0, nil
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
