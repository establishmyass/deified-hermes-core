package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"sync"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

func TestTier1CredentialScope(t *testing.T) {
	f := setup(t, KernelPeer{}, time.Second, 1, nil)
	c := f.connect(t)
	base := map[string]any{"actor_user_id": "operator", "actor_role": "owner", "workspace_id": "ops", "preset_name": "check", "args": []string{"first", "second"}}
	const method = "script.run"
	now := time.Now().Unix()
	valid := principalToken(f.key, "1", method, base, now+60)
	for _, tc := range []struct {
		name, token string
		id          int
		change      map[string]any
	}{
		{"bare owner", "", 1, nil}, {"malformed", "junk", 1, nil}, {"invalid signature", principalToken(make([]byte, 32), "1", method, base, now+60), 1, nil},
		{"expired", principalToken(f.key, "1", method, base, now-1), 1, nil}, {"long lived", principalToken(f.key, "1", method, base, now+3600), 1, nil},
		{"other method", principalToken(f.key, "1", "proxy.reload", base, now+60), 1, nil}, {"other request", valid, 2, nil},
		{"other actor", valid, 1, map[string]any{"actor_user_id": "someone"}}, {"other workspace", valid, 1, map[string]any{"workspace_id": "other"}},
		{"member", valid, 1, map[string]any{"actor_role": "member"}}, {"changed arguments", valid, 1, map[string]any{"args": []string{"second", "first"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := maps.Clone(base)
			maps.Copy(p, tc.change)
			if tc.token != "" {
				p["principal_token"] = tc.token
			}
			c.send(t, tc.id, method, p, policyDenied)
			if f.runner.count() != 0 {
				t.Fatal("denied request reached the host")
			}
		})
	}
	base["principal_token"] = valid
	c.send(t, 1, method, base, 0)
	if f.runner.count() != 1 {
		t.Fatal("missing authorized call")
	}
}

func TestUnconfiguredTier1KeyDeniesSignedOwner(t *testing.T) {
	f := setup(t, KernelPeer{}, time.Second, 1, nil, func(s *Server) {
		peers := s.Handler.Policy
		s.Handler.Policy = &policy.Config{PeerUIDs: peers.PeerUIDs, PeerGIDs: peers.PeerGIDs, Units: peers.Units}
	})
	p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
	p["principal_token"] = principalToken(f.key, "1", "systemd.restart", p, time.Now().Unix()+60)
	f.connect(t).send(t, 1, "systemd.restart", p, policyDenied)
	if f.runner.count() != 0 {
		t.Fatal("mutation dispatched without a host key")
	}
}

func TestMutationJournalOrderAndOutcome(t *testing.T) {
	for _, outcome := range []string{"completed", "failed", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			var journal *audit.Log
			host := testOps(func(_ context.Context, _ string, _ policy.Params) (ops.Action, error) {
				return func(ctx context.Context) (any, error) {
					tail, err := journal.Tail(ctx, 2, 65536)
					if err != nil || !tail.ChainOK || len(tail.Entries) != 1 || tail.Entries[0].Decision != "allow" || tail.Entries[0].RequestID != "83" {
						t.Error("authorization missing at dispatch", tail, err)
					}
					switch outcome {
					case "timeout":
						<-ctx.Done()
						return nil, ctx.Err()
					case "failed":
						return nil, errors.New("fixture failure")
					}
					return "ok", nil
				}, nil
			})
			f := setup(t, KernelPeer{}, 500*time.Millisecond, 1, host, func(s *Server) { journal = s.Handler.Audit.(*audit.Log) })
			params := map[string]any{"actor_user_id": "operator", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
			params["principal_token"] = principalToken(f.key, "83", "systemd.restart", params, time.Now().Unix()+60)
			code := 0
			decision := "completed"
			if outcome != "completed" {
				code = internalError
				decision = "failed"
			}
			f.connect(t).send(t, 83, "systemd.restart", params, code)
			tail, err := f.log.Tail(context.Background(), 3, 65536)
			if err != nil || !tail.ChainOK || len(tail.Entries) != 2 {
				t.Fatal(tail, err)
			}
			auth, completion := tail.Entries[0], tail.Entries[1]
			if completion.Decision != decision || completion.ErrorCode != code || completion.RequestID != auth.RequestID || completion.PrevHash != auth.Hash {
				t.Fatal(completion)
			}
		})
	}
}

type stalledJournal struct {
	Journal
	blockID                    string
	started, release, finished chan struct{}
}

func (j *stalledJournal) Append(e audit.Event) error {
	if e.RequestID == j.blockID {
		defer close(j.finished)
		close(j.started)
		<-j.release
	}
	return j.Journal.Append(e)
}

type peerFunc func(*net.UnixConn) (uint32, uint32, error)

func (f peerFunc) Credentials(c *net.UnixConn) (uint32, uint32, error) { return f(c) }

func TestBlockedJournalBoundsRejectionsAndRequests(t *testing.T) {
	const budget = 600 * time.Millisecond
	second := make(chan struct{})
	n := 0
	peers := peerFunc(func(c *net.UnixConn) (uint32, uint32, error) {
		n++
		if n == 1 {
			return 0, 0, errors.New("fixture rejection")
		}
		if n == 2 {
			close(second)
		}
		return (KernelPeer{}).Credentials(c)
	})
	j := &stalledJournal{started: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
	f := setup(t, peers, budget, 2, nil, func(s *Server) { j.Journal = s.Handler.Audit; s.Handler.Audit = j })
	rejected := f.connect(t)
	select {
	case <-j.started:
	case <-time.After(time.Second):
		t.Fatal("rejection never reached journal")
	}
	defer func() { close(j.release); <-j.finished }()
	start := time.Now()
	allowed := f.connect(t)
	select {
	case <-second:
	case <-time.After(budget / 2):
		t.Fatal("accept waited for rejection audit")
	}
	p := map[string]any{"actor_role": "owner", "actor_user_id": "operator", "workspace_id": "ws", "unit": "fixture.service"}
	p["principal_token"] = principalToken(f.key, "1", "systemd.restart", p, time.Now().Unix()+60)
	allowed.send(t, 1, "systemd.restart", p, internalError)
	rejected.reply(t, policyDenied)
	if elapsed := time.Since(start); elapsed > budget+100*time.Millisecond {
		t.Fatalf("request exceeded deadline: %v", elapsed)
	}
	if f.runner.count() != 0 {
		t.Fatal("mutation ran with stalled journal")
	}
}

func TestTier0PrincipalScope(t *testing.T) {
	f := setup(t, KernelPeer{}, 3*time.Second, 2, nil)
	c := f.connect(t)
	for _, method := range []string{"host.metrics", "systemd.status", "systemd.logs", "container.list", "container.logs", "audit.tail"} {
		p := map[string]any{"actor_user_id": "usr_granted", "actor_role": "owner", "workspace_id": "ws"}
		switch method {
		case "systemd.status", "systemd.logs":
			p["unit"] = "fixture.service"
		case "container.logs":
			p["id"] = "web"
		}
		c.send(t, 1, method, p, policyDenied)
	}
	const method = "systemd.logs"
	p := map[string]any{"actor_user_id": "usr_granted", "actor_role": "member", "workspace_id": "ws", "unit": "fixture.service", "max_lines": 10}
	exp := time.Now().Unix() + 60
	valid := principalToken(f.key, "1", method, p, exp)
	for _, token := range []any{123, "bad.mac", principalToken(make([]byte, 32), "1", method, p, exp),
		principalToken(f.key, "1", method, p, exp-65), principalToken(f.key, "1", method, p, exp+120),
		principalToken(f.key, "2", method, p, exp), principalToken(f.key, "1", "systemd.status", p, exp)} {
		p["principal_token"] = token
		c.send(t, 1, method, p, policyDenied)
	}
	p["principal_token"] = valid
	for k, v := range map[string]any{"actor_role": "owner", "workspace_id": "other", "unit": "other.service", "max_lines": 11} {
		changed := maps.Clone(p)
		changed[k] = v
		c.send(t, 1, method, changed, policyDenied)
	}
	if f.runner.count() != 0 {
		t.Fatal("unsigned or mismatched request reached the host")
	}
	c.send(t, 1, method, p, 0)
}

func TestStalledWriterRetainsDeniedRequest(t *testing.T) {
	j := &stalledJournal{blockID: "1", started: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
	f := setup(t, KernelPeer{}, 400*time.Millisecond, 4, nil, func(s *Server) {
		s.Handler.admissions = make(chan struct{}, 2)
		j.Journal = s.Handler.Audit
		s.Handler.Audit = j
	})
	release := sync.OnceFunc(func() { close(j.release) })
	defer release()
	first := f.connect(t)
	p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
	p["principal_token"] = principalToken(f.key, "1", "systemd.logs", p, time.Now().Unix()+60)
	if err := json.NewEncoder(first.Conn).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "systemd.logs", "params": p}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-j.started:
	case <-time.After(time.Second):
		t.Fatal("writer did not stall")
	}
	second := f.connect(t)
	second.send(t, 2, "host.metrics", map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws"}, policyDenied)
	first.reply(t, internalError)
	// Both responses timed out but both audit reservations are still occupied.
	f.connect(t).reply(t, rateLimited)
	if _, err := second.Write([]byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	second.reply(t, rateLimited)
	first.Close()
	second.Close()
	release()
	f.end()
	got, err := f.log.Tail(context.Background(), 3, audit.MaxTailBytes)
	if err != nil || !got.ChainOK || len(got.Entries) != 2 || got.Entries[0].RequestID != "1" || got.Entries[0].Decision != "allow" || got.Entries[0].ErrorCode != 0 ||
		got.Entries[1].RequestID != "2" || got.Entries[1].Decision != "deny" || got.Entries[1].ErrorCode != policyDenied {
		t.Fatalf("audit after writer recovery = %+v, %v", got, err)
	}
}
