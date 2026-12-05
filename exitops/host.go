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
		return out.Bytes(), fmt.Errorf("ssh %s: %w: %s", h.Dest, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
