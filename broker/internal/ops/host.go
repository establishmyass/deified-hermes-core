package ops

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent-broker/internal/policy"
)

type Action func(context.Context) (any, error)

type Host struct {
	config        *policy.Config
	runner        Runner
	engine        string
	remote        []string
	inspectFormat string
}

func New(c *policy.Config, r Runner, engine string) (*Host, error) {
	h := &Host{config: c, runner: r}
	switch engine {
	case "docker":
		h.engine = "/usr/bin/docker"
		h.inspectFormat = "{{.Id}} {{json .Config.Labels}}"
		h.remote = []string{"--host", "unix:///run/docker.sock"}
	case "podman":
		h.engine = "/usr/bin/podman"
		h.inspectFormat = "{{.ID}} {{json .Config.Labels}}"
		h.remote = []string{"--remote", "--url", "unix:///run/podman/podman.sock"}
	default:
		return nil, errors.New("expected docker or podman")
	}
	return h, nil
}

func (h *Host) container(ctx context.Context, logs bool, args ...string) (Output, error) {
	return h.runner.Run(ctx, logs, h.engine, append(append([]string{}, h.remote...), args...)...)
}

var fullID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (h *Host) managedID(ctx context.Context, target string) (string, error) {
	// Inspect only the immutable ID and labels. Never log or return container env.
	out, err := h.container(ctx, false, "container", "inspect", "--format", h.inspectFormat, target)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || out.Truncated {
		return "", policy.ErrDenied
	}
	id, raw, ok := strings.Cut(strings.TrimSpace(out.Text), " ")
	key, value, _ := strings.Cut(h.config.Label, "=")
	var labels map[string]string
	if !ok || !fullID.MatchString(id) || json.Unmarshal([]byte(raw), &labels) != nil || labels["managed-by"] != "deified-agent" || (h.config.Label != "" && labels[key] != value) {
		return "", policy.ErrDenied
	}
	return id, nil
}

type Status struct {
	Active string  `json:"active_state"`
	Sub    string  `json:"sub_state"`
	PID    uint64  `json:"main_pid"`
	Memory *uint64 `json:"memory_bytes"`
}

func (h *Host) status(ctx context.Context, unit string) (Status, error) {
	out, err := h.runner.Run(ctx, false, "/usr/bin/systemctl", "show", "--property=ActiveState,SubState,MainPID,MemoryCurrent", unit)
	if err != nil {
		return Status{}, err
	}
	var s Status
	for _, line := range strings.Split(out.Text, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "ActiveState":
			s.Active = v
		case "SubState":
			s.Sub = v
		case "MainPID":
			s.PID, err = strconv.ParseUint(v, 10, 64)
		case "MemoryCurrent":
			if v != "" && v != "[not set]" && v != "infinity" {
				n, e := strconv.ParseUint(v, 10, 64)
				if e != nil {
					return s, e
				}
				s.Memory = &n
			}
		}
	}
	if out.Truncated || s.Active == "" || s.Sub == "" {
		return s, errors.New("incomplete systemd status")
	}
	return s, err
}

type Container struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Listing struct {
	Containers []Container `json:"containers"`
	Truncated  bool        `json:"truncated"`
}

func (h *Host) list(ctx context.Context) (any, error) {
	args := []string{"container", "ls", "--all", "--no-trunc", "--filter", "label=" + policy.ManagedLabel}
	if extra := h.config.Label; extra != "" && extra != policy.ManagedLabel {
		args = append(args, "--filter", "label="+extra)
	}
	out, err := h.container(ctx, false, append(args, "--format", "{{.ID}} {{.Names}}")...)
	if err != nil {
		return nil, err
	}
	rows := []Container{}
	for _, line := range strings.SplitAfter(out.Text, "\n") {
		if line == "" || (out.Truncated && !strings.HasSuffix(line, "\n")) {
			continue
		}
		id, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || !fullID.MatchString(id) {
			return nil, errors.New("invalid container list")
		}
		rows = append(rows, Container{id, name})
	}
	// The typed JSON listing also fits the 64 KiB result limit.
	result := Listing{rows, out.Truncated}
	size := len(`{"containers":[],"truncated":false}`)
	for i, row := range rows {
		b, _ := json.Marshal(row)
		size += len(b) + 1
		if size > MaxOutput {
			result.Containers = rows[:i]
			result.Truncated = true
			break
		}
	}
	return result, nil
}

// Prepare resolves names against host state before the caller journals a
// mutation. The resulting action addresses the inspected ID, never its alias.
func (h *Host) Prepare(ctx context.Context, name string, p policy.Params) (Action, error) {
	switch name {
	case "host.metrics":
		return func(context.Context) (any, error) { return metrics() }, nil
	case "systemd.status":
		return func(ctx context.Context) (any, error) { return h.status(ctx, p.Unit) }, nil
	case "systemd.logs":
		return h.command("/usr/bin/journalctl", "--no-pager", "-n", strconv.Itoa(p.Lines), "-u", p.Unit), nil
	case "systemd.restart":
		return h.command("/usr/bin/systemctl", "--no-ask-password", "restart", p.Unit), nil
	case "container.list":
		return h.list, nil
	case "container.start", "container.stop", "container.restart", "container.logs":
		id, err := h.managedID(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		verb := strings.TrimPrefix(name, "container.")
		args := []string{"container", verb}
		if verb == "logs" {
			args = append(args, "--tail", strconv.Itoa(p.Lines))
		}
		return func(ctx context.Context) (any, error) { return h.container(ctx, verb == "logs", append(args, id)...) }, nil
	case "proxy.reload":
		return h.command(h.config.Proxy[0], h.config.Proxy[1:]...), nil
	case "script.run":
		script := h.config.Presets[p.Preset]
		return func(ctx context.Context) (any, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Duration(script.TimeoutSec)*time.Second)
			defer cancel()
			return h.runner.Run(ctx, false, script.Path, p.Args...)
		}, nil
	}
	return nil, policy.ErrDenied
}

func (h *Host) command(path string, args ...string) Action {
	return func(ctx context.Context) (any, error) { return h.runner.Run(ctx, false, path, args...) }
}
