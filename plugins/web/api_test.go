package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCore answers the plugin's calls. Events it returns are sent as notifications before the reply,
// as hermesd does when replaying.
type fakeCore struct {
	mu    sync.Mutex
	calls []message
}

func (f *fakeCore) answer(m message) (result any, rerr *rpcError, events []string) {
	var params struct {
		Token    string `json:"token"`
		AfterSeq int64  `json:"afterSeq"`
	}
	_ = json.Unmarshal(m.Params, &params)
	if m.Method == "identity.login.finish" {
		return map[string]any{"token": "T1", "expiresAt": time.Now().Add(time.Hour).UnixMilli()}, nil, nil
	}
	if params.Token != "T1" {
		return nil, &rpcError{-32001, "not logged in"}, nil
	}
	if m.Method == "events.subscribe" {
		return map[string]any{}, nil, []string{
			`{"sessionId":"s1","seq":6,"type":"turn.started","data":{}}`,
			`{"sessionId":"s2","seq":7,"type":"turn.started","data":{}}`,
		}
	}
	return map[string]any{"sessions": []any{}}, nil, nil
}

func (f *fakeCore) seen() []message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]message(nil), f.calls...)
}

func startPlugin(t *testing.T) (*plugin, *fakeCore, *httptest.Server) {
	toCore, toCoreW := io.Pipe()
	fromCore, fromCoreW := io.Pipe()
	p := &plugin{core: newCore(toCoreW)}
	f := &fakeCore{}
	go p.serveCore(fromCore)
	go func() {
		in := bufio.NewScanner(toCore)
		out := json.NewEncoder(fromCoreW)
		for in.Scan() {
			var m message
			_ = json.Unmarshal(in.Bytes(), &m)
			f.mu.Lock()
			f.calls = append(f.calls, m)
			f.mu.Unlock()
			result, rerr, events := f.answer(m)
			for _, e := range events {
				_ = out.Encode(map[string]any{"jsonrpc": "2.0", "method": "event", "params": json.RawMessage(e)})
			}
			reply := map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result}
			if rerr != nil {
				reply = map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": rerr}
			}
			_ = out.Encode(reply)
		}
	}()
	srv := httptest.NewServer(p.handler(t.TempDir()))
	t.Cleanup(func() {
		p.hub.closeAll()
		srv.Close()
		_ = fromCoreW.Close()
		_ = toCore.Close()
	})
	return p, f, srv
}

func post(t *testing.T, srv *httptest.Server, path, body string, header map[string]string) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestLoginCookieCarriesTheToken(t *testing.T) {
	_, f, srv := startPlugin(t)

	res := post(t, srv, "/api/identity.login.finish", `{"ceremonyId":"c","credential":{}}`, nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || strings.Contains(string(body), "T1") {
		t.Fatalf("login: %d %s", res.StatusCode, body)
	}
	c := res.Cookies()[0]
	if c.Name != tokenCookie || c.Value != "T1" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", c)
	}

	cookie := map[string]string{"Cookie": tokenCookie + "=T1"}
	// A token in the body is ignored; only the cookie counts.
	if res := post(t, srv, "/api/session.list", `{"workspaceId":"w","token":"T1"}`, nil); res.StatusCode != 401 {
		t.Fatalf("body token accepted: %d", res.StatusCode)
	}
	if res := post(t, srv, "/api/session.list", `{"workspaceId":"w"}`, cookie); res.StatusCode != 200 {
		t.Fatalf("session.list with cookie: %d", res.StatusCode)
	}
	if res := post(t, srv, "/api/events.subscribe", `{}`, cookie); res.StatusCode != 404 {
		t.Fatalf("unlisted method relayed: %d", res.StatusCode)
	}

	before := len(f.seen())
	for _, h := range []map[string]string{
		{"Cookie": tokenCookie + "=T1", "Origin": "http://evil.example"},
		{"Cookie": tokenCookie + "=T1", "Sec-Fetch-Site": "cross-site"},
	} {
		if res := post(t, srv, "/api/turn.submit", `{"sessionId":"s1","input":{"text":"x"}}`, h); res.StatusCode != 403 {
			t.Fatalf("cross-origin request with %v: %d", h, res.StatusCode)
		}
	}
	if len(f.seen()) != before {
		t.Fatal("a cross-origin request reached the core")
	}
}

func TestEventStreamResumesAndNeedsLogin(t *testing.T) {
	p, f, srv := startPlugin(t)

	res, err := http.Get(srv.URL + "/api/events?session=s1")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("stream without login: %d", res.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/events?session=s1&after=2", nil)
	req.Header.Set("Cookie", tokenCookie+"=T1")
	req.Header.Set("Last-Event-ID", "5")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	calls := f.seen()
	if got := string(calls[len(calls)-1].Params); !strings.Contains(got, `"afterSeq":5`) {
		t.Fatalf("subscribe params %s, want afterSeq from Last-Event-ID", got)
	}

	p.hub.publish(json.RawMessage(`{"sessionId":"s1","seq":null,"type":"message.delta","data":{"text":"hi"}}`))
	r := bufio.NewReader(res.Body)
	var got []string
	for len(got) < 3 {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line != "\n" {
			got = append(got, strings.TrimSuffix(line, "\n"))
		}
	}
	want := []string{
		"id: 6",
		`data: {"sessionId":"s1","seq":6,"type":"turn.started","data":{}}`,
		// the delta has no id, so a reconnect resumes after seq 6
		`data: {"sessionId":"s1","seq":null,"type":"message.delta","data":{"text":"hi"}}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("stream:\n%s\nwant (session s2's event left out):\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
