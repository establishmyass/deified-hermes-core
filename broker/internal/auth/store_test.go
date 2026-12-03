package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agent-broker/internal/audit"
)

func TestPasskeyBindsRPOriginUserVerificationAndAction(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	creds := Credentials{Actor: "owner", Origin: "https://owner.example", PWAOrigin: "https://app.example", RPID: "owner.example", CredentialID: b64.EncodeToString([]byte("fixture")), PublicKey: pub}
	s, err := Open(creds, filepath.Join(t.TempDir(), "state"), func(audit.Event) error { return nil }, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	summary := `{"method":"host.exec","params":{"argv":["ls","/var/log"]}}`
	p, err := s.Request(summary, audit.Event{})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Challenge(p.ID)
	raw, _ := b64.DecodeString(c.Challenge)
	digest := sha256.Sum256([]byte(summary))
	if len(raw) != 64 || !bytes.Equal(raw[32:], digest[:]) {
		t.Fatal("challenge omits action digest")
	}
	sign := func(origin, rp, challenge string, flags byte) *Assertion {
		client, _ := json.Marshal(map[string]string{"origin": origin, "type": "webauthn.get", "challenge": challenge})
		raw := make([]byte, 37)
		h := sha256.Sum256([]byte(rp))
		copy(raw, h[:])
		raw[32] = flags
		binary.BigEndian.PutUint32(raw[33:], 1)
		ch := sha256.Sum256(client)
		h = sha256.Sum256(append(raw, ch[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		a := &Assertion{ID: creds.CredentialID, RawID: creds.CredentialID, Type: "public-key"}
		a.Response.Signature = b64.EncodeToString(sig)
		a.Response.ClientData = b64.EncodeToString(client)
		a.Response.AuthData = b64.EncodeToString(raw)
		return a
	}
	for _, a := range []*Assertion{sign("https://elsewhere.example", creds.RPID, c.Challenge, 5), sign(creds.Origin, "elsewhere.example", c.Challenge, 5), sign(creds.Origin, creds.RPID, c.Challenge, 1), sign(creds.Origin, creds.RPID, b64.EncodeToString(raw[:32]), 5)} {
		if err := s.Approve(p.ID, p.Hash, "", a); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if err := s.Approve(p.ID, p.Hash, "", sign(creds.Origin, creds.RPID, c.Challenge, 5)); err != nil {
		t.Fatal(err)
	}
	if s.Consume(p.ID, Hash(`{"method":"host.exec","params":{"argv":["rm","-rf","/"]}}`)) {
		t.Fatal("parameter swap accepted")
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume(p.ID, p.Hash) {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal(winners.Load())
	}
}
func TestRestartRetainsTOTPReplayAndLockout(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	c := Credentials{Actor: "owner", RPID: "owner.example", Origin: "https://owner.example", PWAOrigin: "https://app.example", TOTP: Base32.EncodeToString([]byte("12345678901234567890"))}
	now := time.Unix(59, 0)
	open := func() *Store {
		s, err := Open(c, state, func(audit.Event) error { return nil }, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	p, _ := s.Request("first", audit.Event{})
	if err := s.Approve(p.ID, p.Hash, "287082", nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open()
	if s.Consume(p.ID, p.Hash) {
		t.Fatal("pending grant survived restart")
	}
	p, _ = s.Request("new", audit.Event{})
	for i := 0; i < 4; i++ {
		if err := s.Approve(p.ID, p.Hash, "287082", nil); !errors.Is(err, ErrInvalid) {
			t.Fatal(i, err)
		}
	}
	if err := s.Approve(p.ID, p.Hash, "287082", nil); !errors.Is(err, ErrLimited) {
		t.Fatal(err)
	}
	s.Close()
	now = now.Add(time.Minute)
	s = open()
	defer s.Close()
	p, _ = s.Request("new", audit.Event{})
	if err := s.Approve(p.ID, p.Hash, totp([]byte("12345678901234567890"), now.Unix()/30), nil); !errors.Is(err, ErrLimited) {
		t.Fatal(err)
	}
	data, _ := json.Marshal(c)
	path := filepath.Join(dir, "credentials")
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("world-readable credentials accepted")
	}
}

func TestCredentialsRejectSharedPWAOriginAndAuditClockSkewAgrees(t *testing.T) {
	shared := Credentials{
		Actor:     "owner",
		Origin:    "https://agent.example",
		PWAOrigin: "https://agent.example",
		RPID:      "agent.example",
		TOTP:      Base32.EncodeToString([]byte("12345678901234567890")),
	}
	if err := shared.Validate(); err == nil {
		t.Fatal("accepted identical approval and PWA origin")
	}
	sameHost := shared
	sameHost.PWAOrigin = "https://agent.example:8443"
	if err := sameHost.Validate(); err == nil {
		t.Fatal("accepted approval origin sharing hostname with PWA origin")
	}
	// Advance clock past deadline DURING audit append: HTTP result, receipt state, and ledger MUST agree.
	now := time.Unix(59, 0)
	var logged []audit.Event
	c := Credentials{
		Actor:     "owner",
		Origin:    "https://approve.example",
		PWAOrigin: "https://agent.example",
		RPID:      "approve.example",
		TOTP:      Base32.EncodeToString([]byte("12345678901234567890")),
	}
	s, err := Open(c, filepath.Join(t.TempDir(), "state"), func(e audit.Event) error {
		logged = append(logged, e)
		now = now.Add(TTL + time.Second)
		return nil
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.Request("clock-skew", audit.Event{Tier: 2, Method: "host.exec"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(p.ID, p.Hash, "287082", nil); err != nil {
		t.Fatalf("expected approval to agree with committed audit event, got %v", err)
	}
	if len(logged) != 1 || logged[0].Decision != "approved" {
		t.Fatalf("unexpected audit events: %+v", logged)
	}
	// Once clock is past TTL, Consume() still fails closed.
	if s.Consume(p.ID, p.Hash) {
		t.Fatal("expired grant was consumed after TTL")
	}
}
