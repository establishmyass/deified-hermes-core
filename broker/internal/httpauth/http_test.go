package httpauth

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/auth"
)

func TestDedicatedOriginRejectsPWAOriginAndJournalsHTTPDenials(t *testing.T) {
	const (
		approvalOrigin = "https://approve.example"
		pwaOrigin      = "https://agent.example"
	)
	var (
		mu     sync.Mutex
		events []audit.Event
	)
	record := func(e audit.Event) error {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		return nil
	}
	creds := auth.Credentials{
		Actor:     "owner",
		Origin:    approvalOrigin,
		PWAOrigin: pwaOrigin,
		RPID:      "approve.example",
		TOTP:      auth.Base32.EncodeToString([]byte("12345678901234567890")),
	}
	store, err := auth.Open(creds, filepath.Join(t.TempDir(), "state"), record, func() time.Time { return time.Unix(59, 0) })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Request(`{"method":"host.exec","params":{"argv":["true"]}}`, audit.Event{Tier: 2, Method: "host.exec"})
	if err != nil {
		t.Fatal(err)
	}
	// GET challenge on dedicated broker origin succeeds.
	getReq := httptest.NewRequest("GET", approvalOrigin+"/broker-auth/challenge/"+p.ID, nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != 200 {
		t.Fatalf("expected 200 on approval origin, got %d", getRec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	cookie := getRec.Result().Cookies()[0]
	payload, _ := json.Marshal(map[string]any{
		"totp":            "287082",
		"approval_id":     p.ID,
		"action_hash":     p.Hash,
		"session_binding": body["session_binding"],
	})
	// 1. Request carrying the container PWA origin MUST fail 403 and be journaled.
	pwaReq := httptest.NewRequest("POST", approvalOrigin+"/broker-auth/approve", bytes.NewReader(payload))
	pwaReq.AddCookie(cookie)
	pwaReq.Header.Set("Origin", pwaOrigin)
	pwaReq.Header.Set("Content-Type", "application/json")
	pwaRec := httptest.NewRecorder()
	h.ServeHTTP(pwaRec, pwaReq)
	if pwaRec.Code != 403 {
		t.Fatalf("expected 403 for PWA origin, got %d", pwaRec.Code)
	}
	// 2. Request hitting the PWA host header MUST fail 403 and be journaled.
	hostReq := httptest.NewRequest("GET", pwaOrigin+"/broker-auth/challenge/"+p.ID, nil)
	hostRec := httptest.NewRecorder()
	h.ServeHTTP(hostRec, hostReq)
	if hostRec.Code != 403 {
		t.Fatalf("expected 403 for PWA host, got %d", hostRec.Code)
	}
	// 3. Missing cookie MUST fail 403 and be journaled.
	noCookieReq := httptest.NewRequest("POST", approvalOrigin+"/broker-auth/approve", bytes.NewReader(payload))
	noCookieReq.Header.Set("Origin", approvalOrigin)
	noCookieReq.Header.Set("Content-Type", "application/json")
	noCookieRec := httptest.NewRecorder()
	h.ServeHTTP(noCookieRec, noCookieReq)
	if noCookieRec.Code != 403 {
		t.Fatalf("expected 403 without cookie, got %d", noCookieRec.Code)
	}
	// 4. Dedicated approval origin with valid cookie + binding + TOTP succeeds (204).
	okReq := httptest.NewRequest("POST", approvalOrigin+"/broker-auth/approve", bytes.NewReader(payload))
	okReq.AddCookie(cookie)
	okReq.Header.Set("Origin", approvalOrigin)
	okReq.Header.Set("Content-Type", "application/json")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != 204 {
		t.Fatalf("expected 204 on dedicated approval origin, got %d", okRec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	var httpDenials int
	for _, ev := range events {
		if ev.Method == "broker-auth.http" && ev.Decision == "deny" {
			httpDenials++
		}
	}
	if httpDenials != 3 {
		t.Fatalf("expected 3 journaled HTTP denials, got %d (%+v)", httpDenials, events)
	}
}
