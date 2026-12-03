package ops

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const MaxOutput = 64 << 10

type Output struct {
	Text      string `json:"output"`
	Truncated bool   `json:"truncated"`
}

type Runner interface {
	Run(ctx context.Context, includeStderr bool, path string, args ...string) (Output, error)
}

type Local struct{}

type limitedBuffer struct {
	data      bytes.Buffer
	truncated bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	n := min(len(p), MaxOutput-w.data.Len())
	w.data.Write(p[:n])
	w.truncated = w.truncated || n < len(p)
	return len(p), nil
}

func (Local) Run(ctx context.Context, includeStderr bool, path string, args ...string) (Output, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 250 * time.Millisecond
	var buf limitedBuffer
	cmd.Stdout = &buf
	if includeStderr {
		cmd.Stderr = &buf
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return Output{}, ctx.Err()
		}
		return Output{}, errors.New("host command failed")
	}
	return Output{strings.ToValidUTF8(buf.data.String(), "?"), buf.truncated}, nil
}
