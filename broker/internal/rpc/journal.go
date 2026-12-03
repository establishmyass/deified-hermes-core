package rpc

import (
	"context"
	"log"

	"agent-broker/internal/audit"
	"agent-broker/internal/policy"
)

type Journal interface {
	Append(audit.Event) error
	Tail(context.Context, int, int) (audit.Tail, error)
}

func NewHandler(p *policy.Config, ops Operations, j Journal) *Handler {
	return &Handler{Policy: p, Ops: ops, Audit: j, writer: make(chan struct{}, 1), reader: make(chan struct{}, 1), admissions: make(chan struct{}, 128)}
}

// Reserve one eventual outcome before reading a request or checking peer policy.
func (h *Handler) admit(ctx context.Context) *call {
	select {
	case h.admissions <- struct{}{}:
		h.pending.Add(1)
		return &call{h: h, ctx: ctx, event: audit.Event{Tier: -1}}
	default:
		return nil
	}
}

func (h *Handler) release() {
	<-h.admissions
	h.pending.Done()
}

func (h *Handler) append(event audit.Event) error {
	err := h.Audit.Append(event)
	if err != nil {
		log.Printf("audit append failed: %v", err)
	}
	return err
}

// Only the response wait expires. The append owns the reservation until the
// writer returns, so even a deadline during an fsync leaves a bounded backlog.
func (c *call) finish(decision string, code int, resp Response) Response {
	c.event.Decision, c.event.ErrorCode = decision, code
	done := make(chan error, 1)
	go func() {
		c.h.writer <- struct{}{}
		err := c.h.append(c.event)
		<-c.h.writer
		c.h.release()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			return resp
		}
	case <-c.ctx.Done():
		// A known denial is final; its reserved append still runs.
		if decision == "deny" {
			return resp
		}
	}
	return Response{Version: "2.0", ID: c.id, Error: &Error{Code: internalError, Message: "Audit unavailable"}}
}

// File I/O (including fsync) cannot be canceled. Keep its slot until the actual
// syscall returns, even when the request has already timed out.
func waitForIO[T any](ctx context.Context, slot chan struct{}, work func() (T, error)) (T, error) {
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case slot <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		<-slot
		return zero, err
	}
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-slot }()
		v, err := work()
		done <- result{v, err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		return r.value, r.err
	}
}
