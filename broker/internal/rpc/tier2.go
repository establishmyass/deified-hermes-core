package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"agent-broker/internal/auth"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

// Go escapes JavaScript line separators even with HTML escaping disabled.
// Preserve literal backslash pairs when producing canonical UTF-8 JSON.
var canonicalUTF8 = strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")

var tier2Fields = map[string][]string{"host.exec": {"argv", "cwd", "timeout"}, "host.file_patch": {"path", "diff"}, "firewall.apply": {"rule"}, "systemd.unit_write": {"unit", "content"}}

func (c *call) tier2(name string, fields map[string]json.RawMessage, ok bool, p policy.Params) (ops.Action, *Response) {
	fail := func(code int, msg string) (ops.Action, *Response) { r := c.fail(code, msg); return nil, &r }
	store := c.h.Approvals
	if store == nil || c.h.PrepareTier2 == nil {
		return fail(approvalRequired, "APPROVAL_REQUIRED")
	}
	rawID := fields["approval_id"]
	id := str(rawID)
	retry := len(rawID) > 0 && !bytes.Equal(rawID, []byte("null"))
	delete(fields, "approval_id")
	if !ok || (retry && id == "") {
		return fail(approvalInvalid, "APPROVAL_INVALID")
	}
	if p.Role != "owner" || p.Actor != store.Owner() || !auth.Identifier.MatchString(p.Workspace) {
		if retry {
			return fail(approvalInvalid, "APPROVAL_INVALID")
		}
		return fail(policyDenied, "POLICY_DENIED")
	}
	op := ops.Tier2{Cwd: "/", Timeout: 30}
	canonical := make(map[string]any)
	for k, v := range fields {
		if k != "actor_user_id" && k != "actor_role" && k != "workspace_id" && !slices.Contains(tier2Fields[name], k) {
			return fail(approvalInvalid, "APPROVAL_INVALID")
		}
		switch k {
		case "argv":
			op.Argv, ok = parseArgs(v)
			canonical[k] = op.Argv
		case "timeout":
			ok = v[0] != 'n' && json.Unmarshal(v, &op.Timeout) == nil
			canonical[k] = op.Timeout
		default:
			ok = v[0] == '"'
			s := str(v)
			canonical[k] = s
			switch k {
			case "cwd":
				op.Cwd = s
			case "path":
				op.Path = s
			case "diff":
				op.Diff = s
			case "rule":
				op.Rule = s
			case "unit":
				op.Unit = s
			case "content":
				op.Content = s
			}
		}
		if !ok {
			if retry {
				return fail(approvalInvalid, "APPROVAL_INVALID")
			}
			return fail(invalidParams, "Invalid params")
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"method": name, "params": canonical}); err != nil || buf.Len() > 96<<10 {
		if retry {
			return fail(approvalInvalid, "APPROVAL_INVALID")
		}
		return fail(invalidParams, "Invalid or oversized action")
	}
	summary := canonicalUTF8.Replace(strings.TrimSuffix(buf.String(), "\n"))
	hash := auth.Hash(summary)
	c.event.Target = brief(id) + "/" + hash
	action, err := c.h.PrepareTier2(name, op)
	if err != nil {
		if retry {
			return fail(approvalInvalid, "APPROVAL_INVALID")
		}
		return fail(invalidParams, "Invalid params")
	}
	if retry {
		if !store.Consume(id, hash) {
			return fail(approvalInvalid, "APPROVAL_INVALID")
		}
		return action, nil
	}
	pending, err := store.Request(summary, c.event)
	if errors.Is(err, auth.ErrLimited) {
		return fail(rateLimited, "RATE_LIMITED")
	}
	if err != nil {
		return fail(internalError, "Challenge unavailable")
	}
	c.event.Target = pending.ID + "/" + pending.Hash
	r := c.finish("approval_required", approvalRequired, Response{Version: "2.0", ID: c.id, Error: &Error{Code: approvalRequired, Message: "APPROVAL_REQUIRED", Data: &pending}})
	return nil, &r
}
