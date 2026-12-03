package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func initReq(version, listen string) message {
	params, _ := json.Marshal(map[string]any{"protocolVersion": version, "config": map[string]string{"listen": listen}})
	return message{ID: json.RawMessage("1"), Method: "initialize", Params: params}
}

func TestInitialize(t *testing.T) {
	p := &plugin{}
	if _, err := p.handle(initReq("hermes/9", "127.0.0.1:0")); err == nil {
		t.Fatal("accepted wrong protocol version")
	}
	res, err := p.handle(initReq(protocol, "127.0.0.1:0"))
	if err != nil {
		t.Fatal(err.Message)
	}
	defer p.ln.Close()
	if got := res.(map[string]any)["kind"]; got != "channel" {
		t.Fatalf("kind = %v", got)
	}
	if _, err := p.handle(initReq(protocol, "127.0.0.1:0")); err == nil {
		t.Fatal("initialized twice")
	}
	if _, err := (&plugin{}).handle(initReq(protocol, p.ln.Addr().String())); err == nil {
		t.Fatal("bound a taken port")
	}
	if _, err := p.handle(message{ID: json.RawMessage("2"), Method: "nope"}); err == nil || err.Code != -32601 {
		t.Fatal("unknown method not rejected")
	}
}

func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	(&plugin{}).handler(t.TempDir()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != 200 || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}
