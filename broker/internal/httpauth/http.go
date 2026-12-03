// Package httpauth serves the browser side of the approval protocol. Caddy must
// route this socket directly and preserve Host. Container-controlled scripts or
// service workers on the approval origin could misrepresent the action to its owner.
package httpauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"agent-broker/internal/auth"
)

const cookieName = "__Secure-broker-session"

type handler struct {
	store *auth.Store
	key   []byte
	slots chan struct{}
}

func New(s *auth.Store) (http.Handler, error) {
	key, err := auth.Random(32)
	if err != nil {
		return nil, err
	}
	return &handler{s, key, make(chan struct{}, 32)}, nil
}
func (h *handler) binding(cookie, id string) string {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(cookie + "/" + id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; connect-src 'self'; script-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(429)
		return
	}
	if r.Method == http.MethodPost {
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
			h.store.RecordHTTPDenial("sec_fetch_site", "")
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	origin := h.store.Origin()
	origins := r.Header.Values("Origin")
	if r.Host != strings.TrimPrefix(origin, "https://") || (len(origins) != 0 && (len(origins) != 1 || origins[0] != origin)) || (r.Method == http.MethodPost && len(origins) != 1) {
		h.store.RecordHTTPDenial("origin_or_host", "")
		w.WriteHeader(403)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/broker-auth/owner.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, ownerJS)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/broker-auth/challenge/"):
		id := strings.TrimPrefix(r.URL.Path, "/broker-auth/challenge/")
		c, ok := h.store.Challenge(id)
		if !ok {
			w.WriteHeader(404)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, ownerPage)
			return
		}
		cookie, err := r.Cookie(cookieName)
		if err != nil || len(cookie.Value) != 43 {
			nonce, err := auth.Random(32)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			cookie = &http.Cookie{Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(nonce), Path: "/broker-auth/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
			http.SetCookie(w, cookie)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			auth.Challenge
			Binding string `json:"session_binding"`
		}{c, h.binding(cookie.Value, id)})
	case r.Method == "POST" && r.URL.Path == "/broker-auth/approve":
		h.approve(w, r)
	default:
		w.WriteHeader(404)
	}
}
func (h *handler) approve(w http.ResponseWriter, r *http.Request) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		w.WriteHeader(415)
		return
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil || len(cookie.Value) != 43 {
		h.store.RecordHTTPDenial("missing_cookie", "")
		w.WriteHeader(403)
		return
	}
	var p struct {
		ID        string          `json:"approval_id"`
		Hash      string          `json:"action_hash"`
		Binding   string          `json:"session_binding"`
		TOTP      string          `json:"totp"`
		Assertion *auth.Assertion `json:"assertion"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	if !hmac.Equal([]byte(p.Binding), []byte(h.binding(cookie.Value, p.ID))) {
		h.store.RecordHTTPDenial("session_binding", p.ID)
		w.WriteHeader(403)
		return
	}
	err = h.store.Approve(p.ID, p.Hash, p.TOTP, p.Assertion)
	switch {
	case err == nil:
		w.WriteHeader(204)
	case errors.Is(err, auth.ErrInvalid):
		w.WriteHeader(403)
	case errors.Is(err, auth.ErrLimited):
		w.WriteHeader(429)
	default:
		w.WriteHeader(500)
	}
}
