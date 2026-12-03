package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agent-broker/internal/auth"
	"agent-broker/internal/httpauth"
	"agent-broker/internal/ops"
)

func TestTier2SocketAndOwnerRoute(t *testing.T) {
	const origin = "https://owner.example"
	var clock atomic.Int64
	clock.Store(59) // RFC 6238 SHA1 vector (six-digit truncation).
	var browser http.Handler
	f := setup(t, KernelPeer{}, 5*time.Second, 8, nil, func(s *Server) {
		creds := auth.Credentials{Actor: "owner", Origin: origin, PWAOrigin: "https://app.example", RPID: "owner.example", TOTP: auth.Base32.EncodeToString([]byte("12345678901234567890"))}
		store, err := auth.Open(creds, filepath.Join(t.TempDir(), "state"), s.Handler.Audit.Append, func() time.Time { return time.Unix(clock.Load(), 0) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		s.Handler.Approvals = store
		s.Handler.PrepareTier2 = func(method string, p ops.Tier2) (ops.Action, error) {
			action, err := ops.PrepareTier2(method, p)
			if err == nil && method == "host.exec" && p.Argv[0] == "rm" {
				action = func(context.Context) (any, error) { t.Error("swapped command reached dispatch"); return nil, nil }
			}
			return action, err
		}
		browser, err = httpauth.New(store)
		if err != nil {
			t.Fatal(err)
		}
	})
	c := f.connect(t)
	seq := 0
	send := func(argv []string, extra map[string]any, code int) Response {
		p := map[string]any{"actor_user_id": "owner", "actor_role": "owner", "workspace_id": "ws", "argv": argv}
		for k, v := range extra {
			p[k] = v
		}
		seq++
		return c.send(t, seq, "host.exec", p, code)
	}
	argv := []string{"ls", "/var/log"}
	send(argv, map[string]any{"approved": true}, approvalInvalid)
	send(argv, map[string]any{"headers": map[string]string{"X-Approved": "true"}}, approvalInvalid)
	send(argv, map[string]any{"approval_id": "guess"}, approvalInvalid)
	challenge := func() *auth.Pending { return send(argv, nil, approvalRequired).Error.Data }
	p := challenge()
	if p == nil || auth.Hash(p.Summary) != p.Hash || p.Expires.Unix() != 179 {
		t.Fatal(p)
	}
	decision := map[string]any{"approval_id": p.ID}
	send(argv, decision, approvalInvalid)
	verify := func(p *auth.Pending, code, site string) int {
		t.Helper()
		req := httptest.NewRequest("GET", origin+"/broker-auth/challenge/"+p.ID, nil)
		w := httptest.NewRecorder()
		browser.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		cookie := w.Result().Cookies()[0]
		data, _ := json.Marshal(map[string]any{"totp": code, "approval_id": p.ID, "action_hash": p.Hash, "session_binding": body["session_binding"]})
		r := httptest.NewRequest("POST", origin+"/broker-auth/approve", bytes.NewReader(data))
		r.AddCookie(cookie)
		r.Header.Set("Origin", site)
		r.Header.Set("Content-Type", "application/json")
		w = httptest.NewRecorder()
		browser.ServeHTTP(w, r)
		return w.Code
	}
	if verify(p, "287082", "https://untrusted.example") != 403 || verify(p, "287082", origin) != 204 {
		t.Fatal("owner route origin or TOTP")
	}
	send([]string{"rm", "-rf", "/"}, decision, approvalInvalid)
	send(argv, map[string]any{"approval_id": p.ID, "workspace_id": "other"}, approvalInvalid)
	r := send(argv, decision, 0)
	if _, ok := r.Result.(map[string]any)["output"].(string); !ok {
		t.Fatal(r)
	}
	send(argv, decision, approvalInvalid)
	replay := challenge()
	if verify(replay, "287082", origin) != 403 {
		t.Fatal("TOTP reused")
	}
	for i := 0; i < 3; i++ {
		if verify(replay, "invalid", origin) != 403 {
			t.Fatal(i)
		}
	}
	for i := 0; i < 2; i++ {
		if verify(replay, "invalid", origin) != 429 {
			t.Fatal("lockout", i)
		}
	}
	clock.Store(959)
	expired := challenge() // At the exact expiry boundary even an approved action cannot run.
	if verify(expired, "523596", origin) != 204 {
		t.Fatal("lockout did not expire")
	}
	clock.Store(1079)
	send(argv, map[string]any{"approval_id": expired.ID}, approvalInvalid)
	tail, err := f.log.Tail(context.Background(), 100, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var decisions []string
	for _, record := range tail.Entries {
		if record.Target == p.ID+"/"+p.Hash {
			decisions = append(decisions, record.Decision)
		}
	}
	if got := strings.Join(decisions, ","); got != "approval_required,deny,approved,allow,completed,deny" {
		t.Fatal(decisions)
	}
}
