package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func initReq(version, listen, origin string) message {
	params, _ := json.Marshal(map[string]any{"protocolVersion": version, "origin": origin, "config": map[string]string{"listen": listen}})
	return message{ID: json.RawMessage("1"), Method: "initialize", Params: params}
}

func TestInitialize(t *testing.T) {
	const origin = "http://localhost:7878"
	p := &plugin{}
	if _, err := p.handle(initReq("hermes/9", "127.0.0.1:0", origin)); err == nil {
		t.Fatal("accepted wrong protocol version")
	}
	for _, bad := range []string{"", "localhost:7878", "file:///x"} {
		if _, err := p.handle(initReq(protocol, "127.0.0.1:0", bad)); err == nil {
			t.Fatalf("accepted origin %q", bad)
		}
	}
	res, err := p.handle(initReq(protocol, "127.0.0.1:0", origin))
	if err != nil {
		t.Fatal(err.Message)
	}
	defer p.ln.Close()
	if got := res.(map[string]any)["kind"]; got != "channel" {
		t.Fatalf("kind = %v", got)
	}
	// The core decides from this whether creating the account needs a setup code.
	if got := res.(map[string]any)["listen"]; got != p.ln.Addr().String() || !strings.HasPrefix(p.ln.Addr().String(), "127.0.0.1:") {
		t.Fatalf("listen = %v, bound %v", got, p.ln.Addr())
	}
	everywhere := &plugin{}
	res, err = everywhere.handle(initReq(protocol, ":0", origin))
	if err != nil {
		t.Fatal(err.Message)
	}
	defer everywhere.ln.Close()
	if got := res.(map[string]any)["listen"]; got != everywhere.ln.Addr().String() || strings.HasPrefix(got.(string), "127.") {
		t.Fatalf("listening on every address reported %v", got)
	}
	if p.origin.String() != origin {
		t.Fatalf("origin = %v", p.origin)
	}
	if _, err := p.handle(initReq(protocol, "127.0.0.1:0", origin)); err == nil {
		t.Fatal("initialized twice")
	}
	if _, err := (&plugin{}).handle(initReq(protocol, p.ln.Addr().String(), origin)); err == nil {
		t.Fatal("bound a taken port")
	}
	if _, err := p.handle(message{ID: json.RawMessage("2"), Method: "nope"}); err == nil || err.Code != -32601 {
		t.Fatal("unknown method not rejected")
	}
}

func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	p := &plugin{origin: &url.URL{Scheme: "http", Host: "example.com"}} // httptest's default host
	p.handler(t.TempDir()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != 200 || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}
