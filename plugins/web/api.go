package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// tokenCookie holds the core's login token. JavaScript can't read it and other sites can't send it.
const tokenCookie = "hermes_token"

// relayed are the core methods the browser may call as POST /api/<method>.
// events.subscribe is reached through GET /api/events instead.
var relayed = map[string]bool{
	"identity.status":          true,
	"identity.register.begin":  true,
	"identity.register.finish": true,
	"identity.login.begin":     true,
	"identity.login.finish":    true,
	"identity.logout":          true,
	"session.create":           true,
	"session.list":             true,
	"turn.submit":              true,
	"turn.interrupt":           true,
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
	case "identity.register.finish", "identity.login.finish":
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
	s := p.hub.add(session)
	defer p.hub.remove(session, s)
	// The core sends the replayed events before its reply; they wait in s until the reply allows the stream.
	if _, err := p.core.call(r.Context(), "events.subscribe",
		map[string]any{"token": token(r), "sessionId": session, "afterSeq": afterSeq}); err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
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

func writeError(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	if re := (*rpcError)(nil); errors.As(err, &re) {
		status = http.StatusBadRequest
		if re.Code == -32001 {
			status = http.StatusUnauthorized
		}
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// maxBacklog bounds the bytes queued for one stream. A client further behind is dropped and
// reconnects from its last seq.
// shortcut: a session whose stored history exceeds this can't replay from 0; page the replay when sessions get that long.
const maxBacklog = 64 << 20

// hub fans the core's events out to the streams watching each session.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[*stream]bool // session id -> streams
}

// stream is one SSE client's queue. Publishing to it never blocks the core connection.
type stream struct {
	mu     sync.Mutex
	frames [][]byte
	size   int
	gone   bool
	wake   chan struct{}
}

func (h *hub) add(session string) *stream {
	s := &stream{wake: make(chan struct{}, 1)}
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

// publish queues one `event` notification's params for the session's streams, as an SSE frame.
// Stored events carry their seq as the SSE id; deltas have none.
func (h *hub) publish(params json.RawMessage) {
	var e struct {
		SessionID string `json:"sessionId"`
		Seq       *int64 `json:"seq"`
	}
	if json.Unmarshal(params, &e) != nil {
		return
	}
	frame := fmt.Appendf(nil, "data: %s\n\n", params)
	if e.Seq != nil {
		frame = fmt.Appendf(nil, "id: %d\n%s", *e.Seq, frame)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs[e.SessionID] {
		s.push(frame, false)
	}
}

func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, streams := range h.subs {
		for s := range streams {
			s.push(nil, true)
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
