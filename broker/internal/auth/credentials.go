// Package auth owns the host-only credentials and single-use Tier 2 approvals.
package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"agent-broker/internal/policy"
)

var Identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
var b64 = base64.RawURLEncoding.Strict()
var Base32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func Random(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err }

type Credentials struct {
	Actor        string `json:"actor_user_id"`
	Origin       string `json:"origin"`
	PWAOrigin    string `json:"pwa_origin"`
	RPID         string `json:"rp_id"`
	TOTP         string `json:"totp_secret,omitempty"`
	CredentialID string `json:"credential_id,omitempty"` // WebAuthn base64url
	PublicKey    []byte `json:"public_key,omitempty"`    // DER SubjectPublicKeyInfo, ES256
}

func validHTTPSOrigin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || raw != "https://"+u.Host || strings.ContainsAny(u.Hostname(), "\r\n\x00*") {
		return nil, false
	}
	return u, true
}

func (c Credentials) Validate() error {
	u, ok := validHTTPSOrigin(c.Origin)
	if !ok || u.Hostname() != c.RPID || !Identifier.MatchString(c.Actor) {
		return errors.New("expected an owner ID and an exact HTTPS origin and RP hostname")
	}
	pwa, ok := validHTTPSOrigin(c.PWAOrigin)
	if !ok || c.PWAOrigin == c.Origin || strings.EqualFold(pwa.Hostname(), u.Hostname()) {
		return errors.New("approval origin must be distinct from the container PWA origin and hostname")
	}
	if c.TOTP == "" && c.CredentialID == "" {
		return errors.New("owner has no authentication factor")
	}
	if c.TOTP != "" {
		secret, err := Base32.DecodeString(c.TOTP)
		if err != nil || len(secret) < 20 {
			return errors.New("invalid TOTP secret")
		}
	}
	if c.CredentialID != "" || len(c.PublicKey) > 0 {
		id, err := b64.DecodeString(c.CredentialID)
		if err != nil || len(id) == 0 || len(id) > 1023 {
			return errors.New("invalid passkey ID")
		}
		if _, err := c.key(); err != nil {
			return err
		}
	}
	return nil
}
func (c Credentials) key() (*ecdsa.PublicKey, error) {
	v, err := x509.ParsePKIXPublicKey(c.PublicKey)
	k, ok := v.(*ecdsa.PublicKey)
	if err != nil || !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("expected ES256 public key")
	}
	return k, nil
}

// The parent and its ancestors must be host-controlled; never follow a final symlink.
func privateFile(path string) ([]byte, error) {
	if err := policy.CheckHostDir(filepath.Dir(path), os.Geteuid()); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	s := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || s.Nlink != 1 || (s.Uid != 0 && int(s.Uid) != os.Geteuid()) || st.Mode().Perm()&0137 != 0 || (st.Mode().Perm()&0040 != 0 && s.Gid != 0) {
		return nil, errors.New("unsafe authentication file owner or permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if len(data) > 65536 {
		return nil, errors.New("authentication file too large")
	}
	return data, err
}
func Load(path string) (Credentials, error) {
	var c Credentials
	data, err := privateFile(path)
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(data, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

type Assertion struct {
	ID                      string          `json:"id"`
	RawID                   string          `json:"rawId"`
	Type                    string          `json:"type"`
	AuthenticatorAttachment string          `json:"authenticatorAttachment,omitempty"`
	ClientExtensionResults  json.RawMessage `json:"clientExtensionResults,omitempty"`
	Response                struct {
		ClientData string  `json:"clientDataJSON"`
		AuthData   string  `json:"authenticatorData"`
		Signature  string  `json:"signature"`
		UserHandle *string `json:"userHandle"`
	} `json:"response"`
}

func (c Credentials) verifyAssertion(a *Assertion, challenge string) (uint32, bool) {
	if c.CredentialID == "" || a.Type != "public-key" || a.ID != c.CredentialID || a.RawID != c.CredentialID {
		return 0, false
	}
	if a.Response.UserHandle != nil && *a.Response.UserHandle != b64.EncodeToString([]byte(c.Actor)) {
		return 0, false
	}
	client, e1 := b64.DecodeString(a.Response.ClientData)
	data, e2 := b64.DecodeString(a.Response.AuthData)
	sig, e3 := b64.DecodeString(a.Response.Signature)
	var cd struct {
		Type, Challenge, Origin string
		CrossOrigin             bool
		TopOrigin               string
	}
	if e1 != nil || e2 != nil || e3 != nil || json.Unmarshal(client, &cd) != nil || cd.Type != "webauthn.get" || cd.Origin != c.Origin || cd.CrossOrigin || cd.TopOrigin != "" || cd.Challenge != challenge {
		return 0, false
	}
	rp := sha256.Sum256([]byte(c.RPID))
	if len(data) != 37 || !bytes.Equal(data[:32], rp[:]) || data[32]&5 != 5 || data[32]&0xc0 != 0 || (data[32]&0x10 != 0 && data[32]&8 == 0) {
		return 0, false
	}
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(data, clientHash[:]...))
	key, err := c.key()
	if err != nil || !ecdsa.VerifyASN1(key, digest[:], sig) {
		return 0, false
	}
	return binary.BigEndian.Uint32(data[33:37]), true
}
