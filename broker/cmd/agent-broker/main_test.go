package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"strconv"
	"testing"
	"time"

	"agent-broker/internal/ops"
)

// Cross-language tests start the real daemon with a host-controlled test clock.
// Only the test binary has this entry point; RPC deadlines still use wall time.
func TestPythonBroker(t *testing.T) {
	args := flag.Args()
	if len(args) == 0 {
		t.Skip("started by the Python client integration suite")
	}
	now := func() time.Time {
		value, err := os.ReadFile(args[0])
		if err != nil {
			panic(err)
		}
		sec, err := strconv.ParseInt(string(value), 10, 64)
		if err != nil {
			panic(err)
		}
		return time.Unix(sec, 0)
	}
	// Keep the specified destructive swap inert even if authorization regresses.
	prepare := func(method string, p ops.Tier2) (ops.Action, error) {
		action, err := ops.PrepareTier2(method, p)
		if err == nil && method == "host.exec" && p.Argv[0] == "rm" {
			action = func(context.Context) (any, error) { return nil, errors.New("test trapped destructive dispatch") }
		}
		return action, err
	}
	if err := run(args[1:], now, prepare); err != nil {
		t.Fatal(err)
	}
}
