package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"agent-broker/internal/audit"
	"agent-broker/internal/auth"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

const (
	parseError       = -32700
	invalidRequest   = -32600
	methodNotFound   = -32601
	invalidParams    = -32602
	internalError    = -32603
	policyDenied     = -32001
	approvalRequired = -32002
	approvalInvalid  = -32003
	rateLimited      = -32004
)

type Operations interface {
	Prepare(context.Context, string, policy.Params) (ops.Action, error)
}
type Tier2Operations func(string, ops.Tier2) (ops.Action, error)

type Handler struct {
	Policy         *policy.Config
	Ops            Operations
	Audit          Journal
	Approvals      *auth.Store
	PrepareTier2   Tier2Operations
	writer, reader chan struct{}
	admissions     chan struct{}
	pending        sync.WaitGroup
}

type Error struct {
	Code    int           `json:"code"`
	Message string        `json:"message"`
	Data    *auth.Pending `json:"data,omitempty"`
}
type Response struct {
	Version  string          `json:"jsonrpc"`
	ID       json.RawMessage `json:"id"`
	Result   any             `json:"result,omitempty"`
	Error    *Error          `json:"error,omitempty"`
	logFrame bool
}
type call struct {
	id        json.RawMessage
	event     audit.Event
	h         *Handler
	ctx       context.Context
	executing bool
}

func (c *call) fail(code int, message string) Response {
	decision := "deny"
	if code == internalError {
		decision = "error"
	}
	if c.executing {
		decision = "failed"
	}
	return c.finish(decision, code, Response{Version: "2.0", ID: c.id, Error: &Error{Code: code, Message: message}})
}

// Parse the two flat wire objects with exact, unique field names. The size
// and key count bounds apply before allocating a potentially large map.
func object(data []byte, maxKeys int) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		if len(fields) >= maxKeys {
			return nil, false
		}
		tok, err := dec.Token()
		k, ok := tok.(string)
		if err != nil || !ok || len(k) > 64 {
			return nil, false
		}
		if _, exists := fields[k]; exists {
			return nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, false
		}
		fields[k] = raw
	}
	_, err := dec.Token()
	return fields, err == nil
}

func str(raw json.RawMessage) string {
	var s string
	if len(raw) > 0 && raw[0] == '"' {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func brief(s string) string {
	const limit = 136 // Includes the longest valid systemd unit name.
	if len(s) <= limit {
		return s
	}
	// Bound user-controlled audit fields, including malformed targets.
	for i := limit; i > 0; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return ""
}

func parseArgs(raw json.RawMessage) ([]string, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('[') {
		return nil, false
	}
	var args []string
	for d.More() {
		if len(args) == 64 {
			return nil, false
		}
		tok, err := d.Token()
		s, ok := tok.(string)
		if err != nil || !ok || len(s) > 1024 {
			return nil, false
		}
		args = append(args, s)
	}
	return args, true
}

func params(fields map[string]json.RawMessage, m policy.Method, p *policy.Params) bool {
	for k, raw := range fields {
		switch k {
		case "actor_user_id", "actor_role", "workspace_id":
			if raw[0] != '"' {
				return false
			}
			continue
		case "approval_id":
			if raw[0] != '"' && !bytes.Equal(raw, []byte("null")) {
				return false
			}
			continue
		}
		if !slices.Contains(m.Fields, k) {
			return false
		}
		switch k {
		case "unit", "id", "preset_name", "stack":
			if raw[0] != '"' {
				return false
			}
		case "max_lines":
			if raw[0] == 'n' || json.Unmarshal(raw, &p.Lines) != nil {
				return false
			}
		case "args":
			args, ok := parseArgs(raw)
			if !ok {
				return false
			}
			p.Args = args
		}
	}
	return true
}

func (c *call) handle(frame []byte) Response {
	h, ctx := c.h, c.ctx
	if !utf8.Valid(frame) || !json.Valid(frame) {
		return c.fail(parseError, "Parse error")
	}
	envelope, ok := object(frame, 8)
	if !ok || str(envelope["jsonrpc"]) != "2.0" {
		return c.fail(invalidRequest, "Invalid Request")
	}
	id := envelope["id"]
	if len(id) == 0 || len(id) > 256 || (id[0] != '"' && id[0] != '-' && (id[0] < '0' || id[0] > '9')) {
		return c.fail(invalidRequest, "Invalid request ID")
	}
	c.id = id
	c.event.RequestID = string(id)
	if id[0] == '"' {
		c.event.RequestID = str(id)
	}
	name := str(envelope["method"])
	if name == "" {
		return c.fail(invalidRequest, "Invalid method")
	}
	c.event.Method = brief(name)
	for key := range envelope {
		if key != "jsonrpc" && key != "id" && key != "method" && key != "params" {
			if m, known := policy.Lookup(name); known && m.Tier == 2 {
				c.event.Tier = 2
				return c.fail(approvalInvalid, "APPROVAL_INVALID")
			}
			return c.fail(invalidRequest, "Invalid Request")
		}
	}
	fields, ok := object(envelope["params"], 12)
	if envelope["params"] == nil {
		ok = true
	}
	p := policy.Params{Actor: str(fields["actor_user_id"]), Role: str(fields["actor_role"]), Workspace: str(fields["workspace_id"]),
		Unit: str(fields["unit"]), ID: str(fields["id"]), Preset: str(fields["preset_name"]), Lines: 50}
	c.event.Actor, c.event.Role, c.event.Workspace = brief(p.Actor), brief(p.Role), brief(p.Workspace)
	m, known := policy.Lookup(name)
	if !known {
		return c.fail(methodNotFound, "Method not found")
	}
	c.event.Tier = m.Tier
	for _, target := range []string{p.Unit, p.ID, p.Preset} {
		if target != "" {
			c.event.Target = brief(target)
			break
		}
	}
	var action ops.Action
	if m.Tier == 2 {
		var reply *Response
		action, reply = c.tier2(name, fields, ok, p)
		if reply != nil {
			return *reply
		}
	} else {
		token := str(fields["principal_token"])
		delete(fields, "principal_token")
		if ok && token == "" {
			return c.fail(policyDenied, "POLICY_DENIED")
		}
		if !ok || !params(fields, m, &p) {
			return c.fail(invalidParams, "Invalid params")
		}
		if h.Policy.Authorize(name, p, id, token) != nil {
			return c.fail(policyDenied, "POLICY_DENIED")
		}
	}
	var result any
	var err error
	if name == "audit.tail" {
		// Include the escaped RPC id, envelope and trailing newline in the wire budget.
		empty, _ := json.Marshal(Response{Version: "2.0", ID: id, Result: json.RawMessage("0")})
		overhead := len(empty) - len("0") + len("\n")
		result, err = waitForIO(ctx, h.reader, func() (audit.Tail, error) {
			return h.Audit.Tail(ctx, p.Lines, audit.MaxTailBytes-overhead)
		})
	} else {
		// Leave time for a durable outcome, including when the action times out.
		actionCtx := ctx
		if deadline, ok := ctx.Deadline(); ok {
			var cancel context.CancelFunc
			actionCtx, cancel = context.WithDeadline(ctx, deadline.Add(-min(time.Until(deadline)/5, 100*time.Millisecond)))
			defer cancel()
		}
		if action == nil {
			action, err = h.Ops.Prepare(actionCtx, name, p)
		}
		if err == nil {
			if actionCtx.Err() != nil {
				return c.fail(internalError, "Request timed out")
			}
			// Refuse to start a mutation until its authorization is durable.
			if m.Tier >= 1 {
				auth := c.event
				auth.Decision = "allow"
				if _, err := waitForIO(actionCtx, h.writer, func() (struct{}, error) {
					return struct{}{}, h.append(auth)
				}); err != nil {
					return c.fail(internalError, "Audit unavailable")
				}
			}
			c.executing = m.Tier >= 1
			if err = actionCtx.Err(); err == nil {
				result, err = action(actionCtx)
			}
		}
	}
	if errors.Is(err, policy.ErrDenied) {
		return c.fail(policyDenied, "POLICY_DENIED")
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return c.fail(internalError, "Request timed out")
	}
	if err != nil {
		return c.fail(internalError, "Host operation failed")
	}
	decision := "allow"
	if c.executing {
		decision = "completed"
	}
	return c.finish(decision, 0, Response{Version: "2.0", ID: id, Result: result, logFrame: name == "host.exec" || name == "systemd.logs" || name == "container.logs"})
}
