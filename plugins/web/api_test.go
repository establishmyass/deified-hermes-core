package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCore answers the plugin's calls. Events it returns are sent as notifications before the reply.
type fakeCore struct {
	mu    sync.Mutex
	calls []message
}

// logins maps the tokens the fake core accepts to how long they stay valid.
var logins = map[string]time.Duration{"T1": time.Hour, "T2": time.Hour, "SHORT": 300 * time.Millisecond}

func (f *fakeCore) answer(m message) (result any, rerr *rpcError, events []string) {
	var params struct {
		Token string `json:"token"`
		TOTP  string `json:"totp"`
	}
	_ = json.Unmarshal(m.Params, &params)
	switch {
	case m.Method == "identity.login" && params.TOTP == "":
		return nil, &rpcError{-32002, "enter the 6-digit code from your authenticator app"}, nil
	case m.Method == "identity.login" || m.Method == "identity.setup":
		return map[string]any{"token": "T1", "expiresAt": time.Now().Add(time.Hour).UnixMilli()}, nil, nil
	}
	if m.Method == "identity.logout" {
		return map[string]any{}, nil, nil
	}
	ttl, ok := logins[params.Token]
	if !ok {
		return nil, &rpcError{-32001, "not logged in"}, nil
	}
	if m.Method == "events.subscribe" {
		// Live events can reach the channel before the reply: another stream on the session
		// keeps the core forwarding it. The stored ones the stream asked for come in the reply.
		stored := []json.RawMessage{json.RawMessage(`{"sessionId":"s1","seq":6,"type":"turn.started","data":{}}`)}
		live := []string{
			`{"sessionId":"s1","seq":7,"type":"message.completed","data":{}}`,
			`{"sessionId":"s2","seq":8,"type":"turn.started","data":{}}`,
		}
		return map[string]any{"events": stored, "expiresAt": time.Now().Add(ttl).UnixMilli()}, nil, live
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
	p.origin, _ = url.Parse(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	t.Cleanup(func() {
		p.hub.end(func(*stream) bool { return true })
		srv.Close()
		_ = fromCoreW.Close()
		_ = toCore.Close()
	})
	return p, f, srv
}

// do sends a request to srv addressed to the plugin's origin, as a browser that opened it would.
func do(t *testing.T, p *plugin, srv *httptest.Server, method, path, body string, header map[string]string) *http.Response {
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Host = p.origin.Host
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if h, ok := header["Host"]; ok {
		req.Host = h
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func post(t *testing.T, p *plugin, srv *httptest.Server, path, body string, header map[string]string) *http.Response {
	return do(t, p, srv, http.MethodPost, path, body, header)
}

func TestLoginCookieCarriesTheToken(t *testing.T) {
	p, f, srv := startPlugin(t)

	// A login that needs a 2FA code fails with the core's code, so the UI can ask for one.
	res := post(t, p, srv, "/api/identity.login", `{"password":"pw"}`, nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 401 || !strings.Contains(string(body), `"code":-32002`) || len(res.Cookies()) != 0 {
		t.Fatalf("login without a code: %d %s", res.StatusCode, body)
	}

	for _, method := range []string{"identity.setup", "identity.login"} {
		res := post(t, p, srv, "/api/"+method, `{"setupCode":"c","password":"pw","totp":"123456"}`, nil)
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || strings.Contains(string(body), "T1") {
			t.Fatalf("%s: %d %s", method, res.StatusCode, body)
		}
		c := res.Cookies()[0]
		if c.Name != tokenCookie || c.Value != "T1" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
			t.Fatalf("%s cookie %+v", method, c)
		}
	}

	cookie := map[string]string{"Cookie": tokenCookie + "=T1"}
	// A token in the body is ignored; only the cookie counts.
	if res := post(t, p, srv, "/api/session.list", `{"workspaceId":"w","token":"T1"}`, nil); res.StatusCode != 401 {
		t.Fatalf("body token accepted: %d", res.StatusCode)
	}
	if res := post(t, p, srv, "/api/session.list", `{"workspaceId":"w"}`, cookie); res.StatusCode != 200 {
		t.Fatalf("session.list with cookie: %d", res.StatusCode)
	}
	if res := post(t, p, srv, "/api/events.subscribe", `{}`, cookie); res.StatusCode != 404 {
		t.Fatalf("unlisted method relayed: %d", res.StatusCode)
	}

	before := len(f.seen())
	for _, h := range []map[string]string{
		{"Cookie": tokenCookie + "=T1", "Origin": "http://evil.example"},
		{"Cookie": tokenCookie + "=T1", "Sec-Fetch-Site": "cross-site"},
	} {
		if res := post(t, p, srv, "/api/turn.submit", `{"sessionId":"s1","input":{"text":"x"}}`, h); res.StatusCode != 403 {
			t.Fatalf("cross-origin request with %v: %d", h, res.StatusCode)
		}
	}
	if len(f.seen()) != before {
		t.Fatal("a cross-origin request reached the core")
	}
}

// A DNS-rebinding page sends its own host name, with matching Origin and Sec-Fetch-Site.
// Anything not addressed to the configured origin is turned away before it reaches the core.
func TestOnlyTheOriginsHostIsServed(t *testing.T) {
	p, f, srv := startPlugin(t)
	evil := map[string]string{"Host": "evil.example:7878", "Origin": "http://evil.example:7878", "Sec-Fetch-Site": "same-origin"}
	if res := post(t, p, srv, "/api/identity.login", `{"password":"pw"}`, evil); res.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("rebinding request: %d", res.StatusCode)
	}
	if len(f.seen()) != 0 {
		t.Fatal("a request for another host reached the core")
	}
	// Opening the UI at the listen address says where it lives.
	res := do(t, p, srv, http.MethodGet, "/", "", map[string]string{"Host": strings.TrimPrefix(srv.URL, "http://")})
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusMisdirectedRequest || !strings.Contains(string(body), `<a href="`+p.origin.String()+`">`) {
		t.Fatalf("UI at the IP address: %d %s", res.StatusCode, body)
	}
	if res := post(t, p, srv, "/api/session.list", `{"workspaceId":"w"}`, map[string]string{"Cookie": tokenCookie + "=T1"}); res.StatusCode != 200 {
		t.Fatalf("request to the origin: %d", res.StatusCode)
	}
}

// openStream opens the SSE stream for session s1 with the given login token.
func openStream(t *testing.T, p *plugin, srv *httptest.Server, token string) *bufio.Reader {
	res := do(t, p, srv, http.MethodGet, "/api/events?session=s1", "", map[string]string{"Cookie": tokenCookie + "=" + token})
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	return bufio.NewReader(res.Body)
}

func TestEventStreamResumesAndNeedsLogin(t *testing.T) {
	p, f, srv := startPlugin(t)

	if res := do(t, p, srv, http.MethodGet, "/api/events?session=s1", "", nil); res.StatusCode != 401 {
		t.Fatalf("stream without login: %d", res.StatusCode)
	}

	res := do(t, p, srv, http.MethodGet, "/api/events?session=s1&after=2", "", map[string]string{"Cookie": tokenCookie + "=T1", "Last-Event-ID": "5"})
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
	for len(got) < 5 {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line != "\n" {
			got = append(got, strings.TrimSuffix(line, "\n"))
		}
	}
	want := []string{
		// the replay first, though seq 7 reached hermes-web before the reply
		"id: 6",
		`data: {"sessionId":"s1","seq":6,"type":"turn.started","data":{}}`,
		"id: 7",
		`data: {"sessionId":"s1","seq":7,"type":"message.completed","data":{}}`,
		// the delta has no id, so a reconnect resumes after seq 7
		`data: {"sessionId":"s1","seq":null,"type":"message.delta","data":{"text":"hi"}}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("stream:\n%s\nwant (session s2's event left out):\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// ends reports whether the stream closes within wait, reading past any queued frames.
func ends(r *bufio.Reader, wait time.Duration) bool {
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, r)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(wait):
		return false
	}
}

func TestStreamEndsWithItsLogin(t *testing.T) {
	p, _, srv := startPlugin(t)

	mine, kept, short := openStream(t, p, srv, "T1"), openStream(t, p, srv, "T2"), openStream(t, p, srv, "SHORT")
	if res := post(t, p, srv, "/api/identity.logout", `{}`, map[string]string{"Cookie": tokenCookie + "=T1"}); res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if !ends(mine, time.Second) {
		t.Fatal("the logged-out token's stream stayed open")
	}
	if ends(kept, 100*time.Millisecond) {
		t.Fatal("logging out one token ended another token's stream")
	}
	// SHORT's login expires 300 ms after it subscribed.
	if !ends(short, time.Second) {
		t.Fatal("the stream outlived its login")
	}
}

func TestSignOutEverywhereEndsEveryStream(t *testing.T) {
	p, _, srv := startPlugin(t)

	mine, other := openStream(t, p, srv, "T1"), openStream(t, p, srv, "T2")
	res := post(t, p, srv, "/api/identity.logout.all", `{}`, map[string]string{"Cookie": tokenCookie + "=T1"})
	if res.StatusCode != 200 || len(res.Cookies()) != 1 || res.Cookies()[0].MaxAge >= 0 {
		t.Fatalf("logout.all: %d, cookies %v", res.StatusCode, res.Cookies())
	}
	if !ends(mine, time.Second) || !ends(other, time.Second) {
		t.Fatal("a stream outlived signing out everywhere")
	}
}

func TestTurningOn2FAEndsOtherLoginsStreams(t *testing.T) {
	p, _, srv := startPlugin(t)

	mine, other := openStream(t, p, srv, "T1"), openStream(t, p, srv, "T2")
	res := post(t, p, srv, "/api/identity.totp.enable", `{"password":"pw","code":"123456"}`, map[string]string{"Cookie": tokenCookie + "=T1"})
	if res.StatusCode != 200 {
		t.Fatalf("totp.enable: %d", res.StatusCode)
	}
	if !ends(other, time.Second) {
		t.Fatal("another login's stream outlived turning on 2FA")
	}
	if ends(mine, 100*time.Millisecond) {
		t.Fatal("the login that turned on 2FA lost its stream")
	}
}
