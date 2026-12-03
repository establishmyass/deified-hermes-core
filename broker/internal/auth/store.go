package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/policy"
)

const TTL = 120 * time.Second

var ErrInvalid = errors.New("APPROVAL_INVALID")
var ErrLimited = errors.New("RATE_LIMITED")

type Pending struct {
	ID      string    `json:"approval_id"`
	Hash    string    `json:"action_hash"`
	Summary string    `json:"summary"`
	Expires time.Time `json:"expires_at"`
}
type Challenge struct {
	Pending
	Challenge    string `json:"challenge"`
	RPID         string `json:"rpId"`
	CredentialID string `json:"credential_id,omitempty"`
}
type record struct {
	Challenge
	event    audit.Event
	approved bool
	deadline time.Time
}
type verifierState struct {
	Step        int64       `json:"last_totp_step"`
	Count       uint32      `json:"sign_count"`
	Failures    []time.Time `json:"failures"`
	LockedUntil time.Time   `json:"locked_until"`
}
type Store struct {
	mu          sync.Mutex // protects pending grants; never held during disk I/O
	verifyMu    sync.Mutex // serializes credential verification and durable replay state
	credentials Credentials
	records     map[string]*record
	now         func() time.Time
	state       verifierState
	path        string
	lock        *os.File
	audit       func(audit.Event) error
}

// Pending grants die on restart. The TOTP watermark, signature counter and
// rolling failure window must survive it, with a single writer across daemons.
func Open(c Credentials, path string, appendEvent func(audit.Event) error, now func() time.Time) (*Store, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := policy.CheckHostDir(filepath.Dir(path), os.Geteuid()); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	s := &Store{credentials: c, records: make(map[string]*record), now: now, path: path, lock: lock, audit: appendEvent}
	data, err := privateFile(path)
	if err == nil {
		err = json.Unmarshal(data, &s.state)
	} else if errors.Is(err, os.ErrNotExist) {
		err = s.save()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error     { return s.lock.Close() }
func (s *Store) Owner() string    { return s.credentials.Actor }
func (s *Store) Origin() string   { return s.credentials.Origin }
func (s *Store) PWAOrigin() string { return s.credentials.PWAOrigin }

// RecordHTTPDenial journals HTTP-layer rejections on /broker-auth/* (origin, host, cookie, binding).
func (s *Store) RecordHTTPDenial(reason, approvalID string) {
	if s.audit == nil {
		return
	}
	target := reason
	if approvalID != "" && len(approvalID) <= 64 {
		target = approvalID + ":" + reason
	}
	_ = s.audit(audit.Event{
		Tier:      2,
		Method:    "broker-auth.http",
		Decision:  "deny",
		ErrorCode: -32003,
		Target:    target,
	})
}
func (s *Store) save() error {
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".auth-state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s.state)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), s.path)
	}
	if err == nil {
		err = dir.Sync()
	}
	return err
}
func Hash(summary string) string {
	h := sha256.Sum256([]byte(summary))
	return hex.EncodeToString(h[:])
}
func (s *Store) Request(summary string, event audit.Event) (Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, r := range s.records {
		if !now.Before(r.deadline) {
			delete(s.records, id)
		}
	}
	if len(s.records) >= 128 {
		return Pending{}, ErrLimited
	}
	random, err := Random(64)
	if err != nil {
		return Pending{}, err
	}
	digest := sha256.Sum256([]byte(summary))
	p := Pending{b64.EncodeToString(random[:32]), hex.EncodeToString(digest[:]), summary, now.Add(TTL).UTC()}
	event.Target = p.ID + "/" + p.Hash
	challenge := Challenge{p, b64.EncodeToString(append(random[32:], digest[:]...)), s.credentials.RPID, s.credentials.CredentialID}
	s.records[p.ID] = &record{Challenge: challenge, event: event, deadline: now.Add(TTL)}
	return p, nil
}
func (s *Store) Challenge(id string) (Challenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || r.approved || !s.now().Before(r.deadline) {
		return Challenge{}, false
	}
	return r.Challenge, true
}
func (s *Store) Consume(id, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || !r.approved || !s.now().Before(r.deadline) || r.Hash != hash {
		return false
	}
	delete(s.records, id)
	return true
}

func totp(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[offset:])&0x7fffffff)%1000000)
}
func (s *Store) verify(code string, a *Assertion, r *record, now time.Time) bool {
	if a != nil {
		if code != "" {
			return false
		}
		count, ok := s.credentials.verifyAssertion(a, r.Challenge.Challenge)
		if !ok || (s.state.Count != 0 && count <= s.state.Count) {
			return false
		}
		s.state.Count = count
		return true
	}
	step := now.Unix() / 30
	if len(code) != 6 || s.credentials.TOTP == "" || step <= s.state.Step {
		return false
	}
	secret, _ := Base32.DecodeString(s.credentials.TOTP)
	if !hmac.Equal([]byte(code), []byte(totp(secret, step))) {
		return false
	}
	s.state.Step = step
	return true
}
func (s *Store) Approve(id, hash, code string, a *Assertion) error {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	now := s.now()
	s.mu.Lock()
	r := s.records[id]
	available := r != nil && now.Before(r.deadline) && !r.approved && r.Hash == hash
	s.mu.Unlock()
	event := audit.Event{Tier: 2, Method: "broker-auth.approve", Decision: "deny", ErrorCode: -32003}
	if r != nil {
		event = r.event
		event.Decision = "deny"
		event.ErrorCode = -32003
	}
	var outcome error
	switch {
	case now.Before(s.state.LockedUntil):
		outcome = ErrLimited
		event.ErrorCode = -32004
	case !available:
		outcome = ErrInvalid
	default:
		if s.verify(code, a, r, now) {
			if !s.now().Before(r.deadline) {
				outcome = ErrInvalid
			} else {
				event.Decision = "approved"
				event.ErrorCode = 0
			}
		} else {
			outcome = ErrInvalid
			s.state.Failures = slices.DeleteFunc(s.state.Failures, func(t time.Time) bool { return !t.After(now.Add(-15 * time.Minute)) })
			s.state.Failures = append(s.state.Failures, now)
			if len(s.state.Failures) >= 5 {
				s.state.LockedUntil = now.Add(15 * time.Minute)
				outcome = ErrLimited
				event.ErrorCode = -32004
			}
		}
		if err := s.save(); err != nil {
			return err
		}
	}
	if err := s.audit(event); err != nil {
		return err
	}
	if outcome == nil {
		// Audit committed the approval decision evaluated before disk flush.
		// Mark receipt approved so HTTP status, receipt state, and durable ledger agree;
		// any later Consume() past r.deadline still fails closed with -32003.
		s.mu.Lock()
		r.approved = true
		s.mu.Unlock()
	}
	return outcome
}
