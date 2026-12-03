package rpc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

type fixtureRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (r *fixtureRunner) Run(_ context.Context, _ bool, path string, args ...string) (ops.Output, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, append([]string{path}, args...))
	if slices.Contains(args, "inspect") {
		return ops.Output{Text: strings.Repeat("a", 64) + " {}"}, nil
	}
	return ops.Output{Text: "fixture"}, nil
}
func (r *fixtureRunner) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }

type testOps func(context.Context, string, policy.Params) (ops.Action, error)

func (f testOps) Prepare(ctx context.Context, name string, p policy.Params) (ops.Action, error) {
	return f(ctx, name, p)
}

type fixture struct {
	key    []byte
	path   string
	log    *audit.Log
	runner *fixtureRunner
	end    func()
}

func setup(t *testing.T, peers PeerChecker, timeout time.Duration, limit int, override Operations, configure ...func(*Server)) fixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "wp05-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c, key := fixturePolicy(t)
	r := new(fixtureRunner)
	host, _ := ops.New(c, r, "docker")
	if override == nil {
		override = host
	}
	path := filepath.Join(dir, "broker.sock")
	server := Server{Handler: NewHandler(c, override, l), Peers: peers, Timeout: timeout, MaxConnections: limit}
	for _, change := range configure {
		change(&server)
	}
	return fixture{key: key, path: path, log: l, runner: r, end: serve(t, path, privateLockFile(t), server)}
}

func fixturePolicy(t *testing.T) (*policy.Config, []byte) {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "tier1.key")
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.yaml")
	data := []byte(fmt.Sprintf(`{"allowed_peer_uids":[%d],"allowed_peer_gids":[%d],
		"tier1_hmac_key_file":%q,"tier0_allowed_members":["usr_granted"],"tier1_allowed_units":["fixture.service"],
		"tier1_preset_scripts":{"check":{"path":"/opt/check","allowed_args_regex":"[a-z]+","timeout_sec":1}}}`, os.Getuid(), os.Getgid(), keyPath))
	if err := os.WriteFile(policyPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := policy.Load(policyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func privateLockFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "broker.lock")
}

func serve(t *testing.T, path, lockPath string, server Server) func() {
	t.Helper()
	ln, err := Listen(path, os.Getgid(), lockPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Serve(ctx, ln); err != nil {
			t.Error(err)
		}
	}()
	end := func() { cancel(); <-done }
	t.Cleanup(end)
	return end
}

type client struct {
	net.Conn
	reader *bufio.Reader
}

func (f fixture) connect(t *testing.T) client {
	t.Helper()
	conn, err := net.DialTimeout("unix", f.path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return client{conn, bufio.NewReader(conn)}
}
func (c client) reply(t *testing.T, code int) Response {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatal(err)
	}
	got := 0
	if resp.Error != nil {
		got = resp.Error.Code
	}
	if got != code || resp.Version != "2.0" {
		t.Fatalf("want %d, got %s", code, line)
	}
	return resp
}
func (c client) send(t *testing.T, id int, method string, params map[string]any, code int) Response {
	t.Helper()
	if err := json.NewEncoder(c.Conn).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		t.Fatal(err)
	}
	resp := c.reply(t, code)
	if string(resp.ID) != fmt.Sprint(id) {
		t.Fatalf("bad id %s", resp.ID)
	}
	return resp
}

func principalToken(key []byte, id, method string, params map[string]any, exp int64) string {
	text := func(name string) string { v, _ := params[name].(string); return v }
	lines := 50
	if v, ok := params["max_lines"].(int); ok {
		lines = v
	}
	scope := []string{"agent-broker/principal/v1", fmt.Sprint(exp), id, method, text("actor_user_id"), text("actor_role"), text("workspace_id"), text("unit"), text("id"), text("preset_name"), fmt.Sprint(lines)}
	args, _ := params["args"].([]string)
	body, _ := json.Marshal(append(scope, args...))
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return fmt.Sprint(exp) + "." + hex.EncodeToString(mac.Sum(nil))
}

func TestSocketPolicyAndAudit(t *testing.T) {
	f := setup(t, KernelPeer{}, 3*time.Second, 4, nil)
	c := f.connect(t)
	id := 0
	call := func(name, role string, args map[string]any, code, hostCalls int) {
		t.Helper()
		id++
		params := map[string]any{"actor_user_id": "usr_granted", "actor_role": role, "workspace_id": "ws_test", "approval_id": nil}
		for k, v := range args {
			params[k] = v
		}
		if m, _ := policy.Lookup(name); m.Tier < 2 {
			if _, set := params["principal_token"]; !set {
				params["principal_token"] = principalToken(f.key, fmt.Sprint(id), name, params, time.Now().Unix()+60)
			}
		}
		before := f.runner.count()
		c.send(t, id, name, params, code)
		if got := f.runner.count() - before; got != hostCalls {
			t.Fatalf("%s made %d host calls, expected %d", name, got, hostCalls)
		}
	}
	for _, bad := range []string{"../sshd.service", "*.service", "foo@bar.service", "caddy.service; id", "a..b.service", "x\n.service", "a\x00.service", "--root=/.service"} {
		for _, method := range []string{"systemd.restart", "systemd.status", "systemd.logs"} {
			call(method, "owner", map[string]any{"unit": bad}, policyDenied, 0)
		}
	}
	call("systemd.restart", "owner", map[string]any{"unit": "fixture.service", "principal_token": nil}, policyDenied, 0)
	call("systemd.restart", "owner", map[string]any{"unit": "other.service"}, policyDenied, 0)
	for _, role := range []string{"member", "viewer", ""} {
		call("systemd.restart", role, map[string]any{"unit": "fixture.service"}, policyDenied, 0)
	}
	call("systemd.logs", "viewer", map[string]any{"unit": "fixture.service"}, policyDenied, 0)
	call("systemd.logs", "member", map[string]any{"unit": "fixture.service", "actor_user_id": "usr_other"}, policyDenied, 0)
	for _, method := range []string{"container.start", "container.stop", "container.restart", "container.logs"} {
		call(method, "owner", map[string]any{"id": "unlabeled"}, policyDenied, 1)
		call(method, "owner", map[string]any{"id": "--privileged"}, policyDenied, 0)
		call(method, "owner", map[string]any{"id": "unlabeled", "labels": map[string]string{"managed-by": "deified-agent"}}, invalidParams, 0)
	}
	for _, method := range []string{"host.exec", "host.file_patch", "firewall.apply", "systemd.unit_write"} {
		call(method, "owner", map[string]any{"approval_id": "fake", "approved": true}, approvalRequired, 0)
	}
	call("container.deploy", "owner", map[string]any{"stack": "fixture"}, policyDenied, 0)
	call("unknown.method", "owner", nil, methodNotFound, 0)
	call("proxy.reload", "owner", nil, policyDenied, 0)
	call("script.run", "owner", map[string]any{"preset_name": "../check"}, policyDenied, 0)
	call("script.run", "owner", map[string]any{"preset_name": "check", "args": []string{"ok", "--extra"}}, policyDenied, 0)
	call("systemd.logs", "owner", map[string]any{"unit": "fixture.service", "max_lines": 501}, policyDenied, 0)
	call("audit.tail", "owner", map[string]any{"max_lines": 201}, policyDenied, 0)
	call("systemd.logs", "member", map[string]any{"unit": "fixture.service", "max_lines": 500}, 0, 1)
	call("systemd.restart", "owner", map[string]any{"unit": "fixture.service"}, 0, 1)
	call("script.run", "owner", map[string]any{"preset_name": "check", "args": []string{"ok"}}, 0, 1)
	id++
	p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "max_lines": 2}
	p["principal_token"] = principalToken(f.key, fmt.Sprint(id), "audit.tail", p, time.Now().Unix()+60)
	resp := c.send(t, id, "audit.tail", p, 0)
	result := resp.Result.(map[string]any)
	if result["chain_ok"] != true || len(result["entries"].([]any)) != 2 {
		t.Fatal(result)
	}
	tail, err := f.log.Tail(context.Background(), 200, 65536)
	if err != nil || !tail.ChainOK || len(tail.Entries) != id+2 {
		t.Fatalf("%d audit entries for %d calls, %v", len(tail.Entries), id, err)
	}
	request := 0
	for _, row := range tail.Entries {
		if row.Decision != "completed" {
			request++
		}
		if row.RequestID != fmt.Sprint(request) || row.Actor == "" || row.Workspace == "" || row.Method == "" {
			t.Fatal(row)
		}
		if (row.ErrorCode == 0 && row.Decision != "allow" && row.Decision != "completed") || (row.ErrorCode != 0 && row.Decision != "deny") {
			t.Fatal(row)
		}
	}
	if tail.Entries[0].ErrorCode != policyDenied || tail.Entries[0].Target != "../sshd.service" {
		t.Fatal(tail.Entries[0])
	}
}

func TestFrameErrorsAndSlowReader(t *testing.T) {
	f := setup(t, KernelPeer{}, 250*time.Millisecond, 8, nil)
	c := f.connect(t)
	for _, tc := range []struct {
		frame string
		code  int
	}{
		{"{", parseError}, {`[]`, invalidRequest},
		{`{"jsonrpc":"2.0","id":"1","id":"2","method":"proxy.reload"}`, invalidRequest},
		{`{"jsonrpc":"2.0","id":"1","method":"proxy.reload","params":{"actor_role":"owner","actor_role":"member"}}`, invalidParams},
		{`{"jsonrpc":"2.0","id":"1","method":"systemd.restart","params":{"unit":"fixture.service","actor_user_id":"user","workspace_id":"ws"}}`, policyDenied},
	} {
		fmt.Fprintln(c.Conn, tc.frame)
		c.reply(t, tc.code)
	}
	// No newline: the first byte beyond the cap must trigger the error.
	if _, err := c.Write(bytes.Repeat([]byte{'x'}, MaxFrame+1)); err != nil {
		t.Fatal(err)
	}
	resp := c.reply(t, invalidRequest)
	if resp.Error.Message != "Frame too large" {
		t.Fatal(resp.Error)
	}
	if _, err := c.reader.ReadByte(); err != io.EOF {
		t.Fatalf("oversize connection still open: %v", err)
	}
	slow := f.connect(t)
	io.WriteString(slow.Conn, "{")
	slow.reply(t, invalidRequest)
	if _, err := slow.reader.ReadByte(); err != io.EOF {
		t.Fatalf("slow connection still open: %v", err)
	}
	tail, err := f.log.Tail(context.Background(), 200, 65536)
	if err != nil || !tail.ChainOK || len(tail.Entries) != 7 {
		t.Fatalf("missing framing audit: %+v %v", tail, err)
	}
}

func TestFrameBoundaryAndPartialEOF(t *testing.T) {
	valid := strings.Repeat(" ", MaxFrame)
	r := bufio.NewReaderSize(strings.NewReader(valid+"\n{}\n{"), 16<<10)
	frame, err := readFrame(r)
	if err != nil || len(frame) != MaxFrame {
		t.Fatalf("%d %v", len(frame), err)
	}
	frame, err = readFrame(r)
	if err != nil || string(frame) != "{}" {
		t.Fatal(string(frame), err)
	}
	if _, err = readFrame(r); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
}

type wrongPeer struct{ uid, gid uint32 }

func (p wrongPeer) Credentials(*net.UnixConn) (uint32, uint32, error) { return p.uid, p.gid, nil }
func TestPeerDeniedBeforeReading(t *testing.T) {
	for _, peer := range []wrongPeer{{uint32(os.Getuid() + 1), uint32(os.Getgid())}, {uint32(os.Getuid()), uint32(os.Getgid() + 1)}} {
		f := setup(t, peer, time.Second, 1, nil)
		f.connect(t).reply(t, policyDenied)
		tail, err := f.log.Tail(context.Background(), 1, 65536)
		if err != nil || len(tail.Entries) != 1 || tail.Entries[0].Decision != "deny" {
			t.Fatal(tail, err)
		}
		f.end()
	}
}

func TestConcurrentConnectionLimit(t *testing.T) {
	f := setup(t, KernelPeer{}, 3*time.Second, 1, nil)
	c := f.connect(t)
	c.send(t, 1, "unknown", nil, methodNotFound)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.connect(t).reply(t, rateLimited) }()
	}
	wg.Wait()
	c.send(t, 2, "unknown", nil, methodNotFound)
}

func TestRequestTimeoutAndShutdownDrain(t *testing.T) {
	for _, drain := range []bool{false, true} {
		entered, release := make(chan struct{}), make(chan struct{})
		handler := testOps(func(context.Context, string, policy.Params) (ops.Action, error) {
			return func(ctx context.Context) (any, error) {
				close(entered)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
					return "done", nil
				}
			}, nil
		})
		timeout := 100 * time.Millisecond
		if drain {
			timeout = 3 * time.Second
		}
		f := setup(t, KernelPeer{}, timeout, 2, handler)
		c := f.connect(t)
		p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws"}
		p["principal_token"] = principalToken(f.key, "1", "host.metrics", p, time.Now().Unix()+60)
		if err := json.NewEncoder(c.Conn).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "host.metrics", "params": p}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("op never entered")
		}
		if drain {
			go f.end()
			// The listener disappears while the operation is still allowed to finish.
			until := time.Now().Add(time.Second)
			for time.Now().Before(until) {
				_, err := os.Lstat(f.path)
				if os.IsNotExist(err) {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
				t.Fatal("listener still published")
			}
			close(release)
			c.reply(t, 0)
		} else {
			c.reply(t, internalError)
		}
		f.end()
	}
}

func TestSocketOwnershipAndSafeStaleReplacement(t *testing.T) {
	lockPath := privateLockFile(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "broker.sock")
	if err := os.Symlink("victim", path); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(path, os.Getgid(), lockPath); err == nil {
		ln.Close()
		t.Fatal("replaced symlink")
	}
	if _, err := os.Readlink(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	ln, err := Listen(path, os.Getgid(), lockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0660 || st.Mode()&os.ModeSocket == 0 {
		t.Fatal(st, err)
	}
	if second, err := Listen(path, os.Getgid(), lockPath); err == nil {
		second.Close()
		t.Fatal("replaced live socket")
	}
}

func TestAuditFailurePreventsMutation(t *testing.T) {
	f := setup(t, KernelPeer{}, time.Second, 1, nil)
	c := f.connect(t)
	path := filepath.Join(filepath.Dir(f.path), "audit.jsonl")
	if err := os.WriteFile(path, []byte("damage"), 0640); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
	params["principal_token"] = principalToken(f.key, "1", "systemd.restart", params, time.Now().Unix()+60)
	c.send(t, 1, "systemd.restart", params, internalError)
	if f.runner.count() != 0 {
		t.Fatal("executed with unavailable audit")
	}
}

func TestAuditTailWireBudget(t *testing.T) {
	f := setup(t, KernelPeer{}, 3*time.Second, 2, nil)
	for i := 1; i <= 200; i++ {
		err := f.log.Append(audit.Event{RequestID: fmt.Sprint(i), Actor: "usr_operator", Workspace: "ws_operations", Role: "owner", Method: "systemd.restart", Target: "web<&>.service", Tier: 1, Decision: "completed"})
		if err != nil {
			t.Fatal(err)
		}
	}
	c := f.connect(t)
	id := strings.Repeat("<", 40)
	rawID, _ := json.Marshal(id)
	p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "max_lines": 200}
	p["principal_token"] = principalToken(f.key, string(rawID), "audit.tail", p, time.Now().Unix()+60)
	err := json.NewEncoder(c.Conn).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": "audit.tail", "params": p})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > 65536 {
		t.Fatalf("audit.tail wrote %d bytes", len(line))
	}
	var resp struct {
		ID     string
		Result struct {
			Entries   []audit.Record
			ChainOK   bool `json:"chain_ok"`
			Truncated bool
		}
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatal(err)
	}
	rows := resp.Result.Entries
	if resp.ID != id || !resp.Result.ChainOK || !resp.Result.Truncated || len(rows) == 0 || len(rows) >= 200 {
		t.Fatalf("invalid tail: %d entries", len(rows))
	}
	for i, row := range rows {
		if row.Seq != uint64(201-len(rows)+i) || row.Target != "web<&>.service" || i > 0 && row.PrevHash != rows[i-1].Hash {
			t.Fatal(row)
		}
	}
}

func TestLogNDJSONBudget(t *testing.T) {
	for _, tc := range []struct {
		name, text    string
		wantTruncated bool
	}{
		{"fits", strings.Repeat("<", 11*1024) + "\"界", false},
		{"overflows", strings.Repeat("<\"界\x00", 10000), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := testOps(func(context.Context, string, policy.Params) (ops.Action, error) {
				return func(context.Context) (any, error) { return ops.Output{Text: tc.text}, nil }, nil
			})
			f := setup(t, KernelPeer{}, 2*time.Second, 1, host)
			c := f.connect(t)
			id := strings.Repeat("界", 84)
			rawID, _ := json.Marshal(id)
			for _, method := range []string{"systemd.logs", "container.logs"} {
				p := map[string]any{"actor_user_id": "usr_granted", "actor_role": "member", "workspace_id": "ws"}
				if method == "systemd.logs" {
					p["unit"] = "fixture.service"
				} else {
					p["id"] = "web"
				}
				p["principal_token"] = principalToken(f.key, string(rawID), method, p, time.Now().Unix()+60)
				if err := json.NewEncoder(c.Conn).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": p}); err != nil {
					t.Fatal(err)
				}
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				line, err := c.reader.ReadBytes('\n')
				if err != nil {
					t.Fatal(err)
				}
				var resp struct {
					ID     string
					Result ops.Output
				}
				if err := json.Unmarshal(line, &resp); err != nil {
					t.Fatal(err)
				}
				out := resp.Result
				if resp.ID != id || len(line) > 65536 || !bytes.Contains(line, []byte("<")) || out.Truncated != tc.wantTruncated ||
					out.Text == "" || (tc.wantTruncated && len(line) < 65536-6) || !strings.HasPrefix(tc.text, out.Text) || (out.Text != tc.text) != tc.wantTruncated {
					t.Fatalf("%s wrote %d bytes, output %d bytes, truncated=%t", method, len(line), len(out.Text), out.Truncated)
				}
			}
		})
	}
}
