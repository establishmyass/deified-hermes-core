package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// tokenCookie holds the core's login token. JavaScript can't read it and other sites can't send it.
const tokenCookie = "hermes_token"

// relayed are the core methods the browser may call as POST /api/<method>.
// events.subscribe is reached through GET /api/events instead.
var relayed = map[string]bool{
	"identity.status":       true,
	"identity.setup":        true,
	"identity.login":        true,
	"identity.logout":       true,
	"identity.logout.all":   true,
	"identity.totp.begin":   true,
	"identity.totp.enable":  true,
	"identity.totp.disable": true,
	"session.create":        true,
	"session.list":          true,
	"turn.submit":           true,
	"turn.interrupt":        true,
}

func (p *plugin) handler(uiDir string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /api/{method}", p.relay)
	mux.HandleFunc("GET /api/events", p.events)
	mux.Handle("GET /", http.FileServer(http.Dir(uiDir)))
	// Rejects state-changing requests whose Sec-Fetch-Site or Origin shows another site sent them.
	csrf := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Another host name may be a DNS-rebinding page, which passes the cross-origin check.
		if !strings.EqualFold(r.Host, p.origin.Host) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusMisdirectedRequest)
			o := html.EscapeString(p.origin.String())
			_, _ = fmt.Fprintf(w, `<!doctype html><title>Deified Hermes</title><p>Deified Hermes answers only at <a href="%s">%s</a>. Open that address.</p>`, o, o)
			return
		}
		csrf.ServeHTTP(w, r)
	})
}

func token(r *http.Request) string {
	if c, err := r.Cookie(tokenCookie); err == nil {
		return c.Value
	}
	return ""
}

func setToken(w http.ResponseWriter, value string, expires time.Time) {
	c := &http.Cookie{Name: tokenCookie, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	http.SetCookie(w, c)
}

// relay calls the core method named in the path with the JSON body as params, plus the cookie's token.
func (p *plugin) relay(w http.ResponseWriter, r *http.Request) {
	method := r.PathValue("method")
	if !relayed[method] {
		http.NotFound(w, r)
		return
	}
	var params map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&params); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the body must be a JSON object"})
		return
	}
	if params == nil {
		params = map[string]json.RawMessage{}
	}
	params["token"], _ = json.Marshal(token(r)) // only ever from the cookie
	res, err := p.core.call(r.Context(), method, params)
	if err != nil {
		writeError(w, err)
		return
	}
	switch method {
	case "identity.setup", "identity.login":
		var login struct {
			Token     string `json:"token"`
			ExpiresAt int64  `json:"expiresAt"`
		}
		if json.Unmarshal(res, &login) != nil || login.Token == "" {
			writeError(w, errors.New("the core returned no login token"))
			return
		}
		setToken(w, login.Token, time.UnixMilli(login.ExpiresAt))
		res = json.RawMessage(`{}`)
	case "identity.logout":
		setToken(w, "", time.Time{})
		t := token(r)
		p.hub.end(func(s *stream) bool { return s.token == t })
	case "identity.logout.all":
		setToken(w, "", time.Time{})
		p.hub.end(func(*stream) bool { return true })
	case "identity.totp.enable":
		// The core ended every other login, so their streams end too.
		t := token(r)
		p.hub.end(func(s *stream) bool { return s.token != t })
	}
	writeJSON(w, http.StatusOK, res)
}

// events streams a session's events as Server-Sent Events, starting after ?after=<seq>.
// EventSource reconnects on its own and sends Last-Event-ID, so the stream resumes where it broke.
func (p *plugin) events(w http.ResponseWriter, r *http.Request) {
	after := r.URL.Query().Get("after")
	if id := r.Header.Get("Last-Event-ID"); id != "" {
		after = id
	}
	afterSeq := int64(0)
	if after != "" {
		n, err := strconv.ParseInt(after, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "after must be an integer"})
			return
		}
		afterSeq = n
	}
	session := r.URL.Query().Get("session")
	s := p.hub.add(session, token(r))
	defer p.hub.remove(session, s)
	// Live events wait in s while the core replies with the stored ones, which go out first.
	res, err := p.core.call(r.Context(), "events.subscribe",
		map[string]any{"token": s.token, "sessionId": session, "afterSeq": afterSeq})
	var sub struct {
		Events    []json.RawMessage `json:"events"`
		ExpiresAt int64             `json:"expiresAt"`
	}
	if err == nil {
		err = json.Unmarshal(res, &sub)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	for _, e := range sub.Events {
		_, f := frame(e)
		if _, err := w.Write(f); err != nil {
			return
		}
	}
	// The stream ends with its login; the browser's reconnect then finds it signed out.
	expired := time.NewTimer(time.Until(time.UnixMilli(sub.ExpiresAt)))
	defer expired.Stop()
	rc := http.NewResponseController(w)
	for {
		frames, gone := s.take()
		for _, f := range frames {
			if _, err := w.Write(f); err != nil {
				return
			}
		}
		if rc.Flush() != nil || gone {
			return
		}
		select {
		case <-s.wake:
		case <-expired.C:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError passes on the core's error message and JSON-RPC code. The UI asks for a 2FA code
// when a login fails with -32002.
func writeError(w http.ResponseWriter, err error) {
	body := map[string]any{"error": err.Error()}
	status := http.StatusBadGateway
	if re := (*rpcError)(nil); errors.As(err, &re) {
		body["code"] = re.Code
		status = http.StatusBadRequest
		if re.Code == -32001 || re.Code == -32002 {
			status = http.StatusUnauthorized
		}
	}
	writeJSON(w, status, body)
}

// maxBacklog bounds the bytes queued for one stream. A client further behind is dropped and
// reconnects from its last seq.
const maxBacklog = 64 << 20

// hub fans the core's events out to the streams watching each session.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[*stream]bool // session id -> streams
}

// stream is one SSE client's queue. Publishing to it never blocks the core connection.
type stream struct {
	token  string // the login it was opened with; it ends with that login
	mu     sync.Mutex
	frames [][]byte
	size   int
	gone   bool
	wake   chan struct{}
}

func (h *hub) add(session, token string) *stream {
	s := &stream{token: token, wake: make(chan struct{}, 1)}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs == nil {
		h.subs = map[string]map[*stream]bool{}
	}
	if h.subs[session] == nil {
		h.subs[session] = map[*stream]bool{}
	}
	h.subs[session][s] = true
	return s
}

func (h *hub) remove(session string, s *stream) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs[session], s)
	if len(h.subs[session]) == 0 {
		delete(h.subs, session)
	}
}

// frame encodes one event as an SSE frame, and names its session.
// Stored events carry their seq as the SSE id; deltas have none.
func frame(event json.RawMessage) (session string, f []byte) {
	var e struct {
		SessionID string `json:"sessionId"`
		Seq       *int64 `json:"seq"`
	}
	_ = json.Unmarshal(event, &e)
	f = fmt.Appendf(nil, "data: %s\n\n", event)
	if e.Seq != nil {
		f = fmt.Appendf(nil, "id: %d\n%s", *e.Seq, f)
	}
	return e.SessionID, f
}

// publish queues one `event` notification's params for the session's streams.
func (h *hub) publish(params json.RawMessage) {
	session, f := frame(params)
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs[session] {
		s.push(f, false)
	}
}

// end ends the streams that match picks.
func (h *hub) end(match func(*stream) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, streams := range h.subs {
		for s := range streams {
			if match(s) {
				s.push(nil, true)
			}
		}
	}
}

// push queues a frame, or ends the stream when drop is set or the backlog is too big.
func (s *stream) push(frame []byte, drop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.size += len(frame)
	if drop || s.size > maxBacklog {
		s.gone = true
	} else if !s.gone {
		s.frames = append(s.frames, frame)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// take returns the queued frames and whether the stream has ended.
func (s *stream) take() ([][]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	frames := s.frames
	s.frames, s.size = nil, 0
	return frames, s.gone
}
