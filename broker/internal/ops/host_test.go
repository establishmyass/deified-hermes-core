package ops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent-broker/internal/policy"
)

type runnerFunc func(context.Context, bool, string, ...string) (Output, error)

func (r runnerFunc) Run(ctx context.Context, stderr bool, path string, args ...string) (Output, error) {
	return r(ctx, stderr, path, args...)
}

func TestContainerActionsPinInspectedID(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, engine := range []string{"docker", "podman"} {
		for _, verb := range []string{"start", "stop", "restart", "logs"} {
			t.Run(engine+"/"+verb, func(t *testing.T) {
				calls := 0
				r := runnerFunc(func(_ context.Context, stderr bool, path string, args ...string) (Output, error) {
					calls++
					if path != "/usr/bin/"+engine {
						t.Fatal(path)
					}
					if calls == 1 {
						if !slices.Contains(args, "inspect") || args[len(args)-1] != "fixture" {
							t.Fatal(args)
						}
						return Output{Text: id + ` {"managed-by":"deified-agent"}`}, nil
					}
					if !slices.Contains(args, verb) || args[len(args)-1] != id || stderr != (verb == "logs") {
						t.Fatal(args)
					}
					if verb == "logs" && !slices.Contains(args, "--tail") {
						t.Fatal(args)
					}
					return Output{Text: "ok"}, nil
				})
				h, err := New(&policy.Config{Label: "managed-by=deified-agent"}, r, engine)
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				action, err := h.Prepare(ctx, "container."+verb, policy.Params{ID: "fixture", Lines: 5})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = action(ctx); err != nil || calls != 2 {
					t.Fatalf("calls %d: %v", calls, err)
				}
			})
		}
	}
}

func TestSystemdAndPolicyCommandsUseExactArgv(t *testing.T) {
	cfg, err := policy.Parse([]byte(`{"allowed_peer_uids":[1],"allowed_peer_gids":[1],
	"tier1_allowed_units":["fixture.service"],"proxy_reload_command":["/opt/proxy","reload","one argument"],
	"tier1_preset_scripts":{"check":{"path":"/opt/check","allowed_args_regex":"[a-z ]+","timeout_sec":2}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		args         []string
	}{
		{"systemd.status", "/usr/bin/systemctl", []string{"show", "--property=ActiveState,SubState,MainPID,MemoryCurrent", "fixture.service"}},
		{"systemd.logs", "/usr/bin/journalctl", []string{"--no-pager", "-n", "3", "-u", "fixture.service"}},
		{"systemd.restart", "/usr/bin/systemctl", []string{"--no-ask-password", "restart", "fixture.service"}},
		{"proxy.reload", "/opt/proxy", []string{"reload", "one argument"}},
		{"script.run", "/opt/check", []string{"one argument"}},
	} {
		r := runnerFunc(func(ctx context.Context, _ bool, path string, args ...string) (Output, error) {
			if path != tc.path || !slices.Equal(args, tc.args) {
				t.Fatalf("%s %q", path, args)
			}
			if tc.method == "script.run" {
				d, ok := ctx.Deadline()
				if !ok || time.Until(d) > 2*time.Second {
					t.Fatal("missing preset deadline")
				}
			}
			return Output{Text: "ActiveState=active\nSubState=running\nMainPID=17\nMemoryCurrent=128\n"}, nil
		})
		h, _ := New(cfg, r, "docker")
		p := policy.Params{Actor: "usr", Role: "owner", Workspace: "ws", Unit: "fixture.service", Lines: 3, Preset: "check", Args: []string{"one argument"}}
		action, err := h.Prepare(context.Background(), tc.method, p)
		if err != nil {
			t.Fatal(err)
		}
		result, err := action(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if tc.method == "systemd.status" {
			s := result.(Status)
			if s.Active != "active" || s.Sub != "running" || s.PID != 17 || s.Memory == nil || *s.Memory != 128 {
				t.Fatal(s)
			}
		}
	}
}

func TestContainerInspectionRequiresBothLabels(t *testing.T) {
	for _, tc := range []struct {
		labels  string
		allowed bool
	}{
		{`{"site":"blue"}`, false}, {`{"managed-by":"deified-agent"}`, false},
		{`{"managed-by":"deified-agent","site":"blue"}`, true},
	} {
		h, _ := New(&policy.Config{Label: "site=blue"}, runnerFunc(func(context.Context, bool, string, ...string) (Output, error) {
			return Output{Text: strings.Repeat("a", 64) + " " + tc.labels}, nil
		}), "docker")
		_, err := h.Prepare(context.Background(), "container.restart", policy.Params{ID: "fixture"})
		if tc.allowed && err != nil || !tc.allowed && !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", tc.labels, err)
		}
	}
}

func TestContainerListAsksRuntimeForLabel(t *testing.T) {
	r := runnerFunc(func(_ context.Context, _ bool, _ string, args ...string) (Output, error) {
		if !slices.Contains(args, "label=managed-by=deified-agent") || !slices.Contains(args, "label=site=blue") || !slices.Contains(args, "--no-trunc") {
			t.Fatal(args)
		}
		return Output{Text: strings.Repeat("a", 64) + " fixture\npartial", Truncated: true}, nil
	})
	h, _ := New(&policy.Config{Label: "site=blue"}, r, "podman")
	res, err := h.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	items := res.(Listing)
	if !items.Truncated || len(items.Containers) != 1 || items.Containers[0].Name != "fixture" {
		t.Fatal(items)
	}
}

func TestLocalCommandBoundsOutputAndTime(t *testing.T) {
	r := Local{}
	data := strings.Repeat("x", MaxOutput+17)
	out, err := r.Run(context.Background(), false, "/usr/bin/printf", "%s", data)
	if err != nil || !out.Truncated || out.Text != data[:MaxOutput] {
		t.Fatalf("captured %d, %v", len(out.Text), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = r.Run(ctx, false, "/usr/bin/sleep", "30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
}

func TestMetricsFromSyntheticProc(t *testing.T) {
	proc := fstest.MapFS{
		"loadavg": {Data: []byte("0.5 1.5 2.5 1/100 32\n")},
		"uptime":  {Data: []byte("120.5 240.0\n")},
		"meminfo": {Data: []byte("MemTotal: 80 kB\nMemAvailable: 30 kB\n")},
	}
	disk := syscall.Statfs_t{Bsize: 4096, Blocks: 100, Bavail: 40}
	m, err := readMetrics(proc, disk)
	want := Metrics{Load1: 0.5, Load5: 1.5, Load15: 2.5, Uptime: 120.5,
		MemoryTotal: 81920, MemoryAvailable: 30720, DiskTotal: 409600, DiskAvailable: 163840}
	if err != nil || m != want {
		t.Fatalf("metrics %+v, %v", m, err)
	}
	delete(proc, "meminfo")
	if _, err := readMetrics(proc, disk); err == nil {
		t.Fatal("missing memory data accepted")
	}
}

func TestUnverifiableContainerNeverGetsAnAction(t *testing.T) {
	id := strings.Repeat("c", 64)
	for _, tc := range []struct {
		out Output
		err error
	}{
		{Output{}, errors.New("missing container")},
		{Output{Text: id + ` {"managed-by":"other"}`}, nil},
		{Output{Text: "name " + `{"managed-by":"deified-agent"}`}, nil},
		{Output{Text: id + ` {"managed-by":"deified-agent"}`, Truncated: true}, nil},
	} {
		r := runnerFunc(func(context.Context, bool, string, ...string) (Output, error) { return tc.out, tc.err })
		h, _ := New(&policy.Config{Label: "managed-by=deified-agent"}, r, "docker")
		action, err := h.Prepare(context.Background(), "container.stop", policy.Params{ID: "fixture"})
		if action != nil || !errors.Is(err, policy.ErrDenied) {
			t.Fatalf("unsafe inspect result, err = %v", err)
		}
	}
}
