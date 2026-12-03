package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/auth"
	"agent-broker/internal/httpauth"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
	"agent-broker/internal/rpc"
)

func run(args []string, now func() time.Time, prepareTier2 rpc.Tier2Operations) error {
	if len(args) > 0 && args[0] == "enroll-owner" {
		return enroll(args[1:])
	}
	flags := flag.NewFlagSet("agent-broker", flag.ContinueOnError)
	credentials := flags.String("credentials", credentialsPath, "host owner credentials")
	authSocket := flags.String("auth-socket", "/run/agent-broker-auth/approve.sock", "host-only Caddy Unix socket in a separate directory")
	authGID := flags.Int("auth-gid", -1, "host approval socket group ID (defaults to the caddy group)")
	socket := flags.String("socket", "/run/agent-broker/broker.sock", "Unix socket in a host-owned directory")
	lock := flags.String("lock-file", "/run/agent-broker-lock/broker.lock", "startup lock in an unmounted broker-owned 0700 directory")
	gid := flags.Int("socket-gid", os.Getegid(), "socket group ID")
	path := flags.String("policy", "/etc/agent-broker/policy.yaml", "host policy (JSON subset of YAML)")
	insecure := flags.Bool("dev-insecure-policy", false, "allow a test policy with insecure ownership or mode")
	auditPath := flags.String("audit", "/var/log/agent-broker/audit.jsonl", "audit log in a host-owned directory")
	stateFile := flags.String("state-file", "", "durable owner auth replay/lockout state (defaults to /var/lib/agent-broker/owner-auth-state.json or sibling of --audit)")
	timeout := flags.Duration("timeout", 30*time.Second, "request deadline including read, operation and write (maximum 30s)")
	maxConn := flags.Int("max-connections", 64, "maximum active connections (1-64)")
	engine := flags.String("container-runtime", "docker", "local socket client: docker or podman")
	if err := flags.Parse(args); err != nil {
		return err
	}
	c, err := policy.Load(*path, *insecure)
	if err != nil {
		return err
	}
	host, err := ops.New(c, ops.Local{}, *engine)
	if err != nil {
		return err
	}
	journal, err := audit.Open(*auditPath)
	if err != nil {
		return err
	}
	defer journal.Close()
	ctx, done := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer done()
	ln, err := rpc.Listen(*socket, *gid, *lock)
	if err != nil {
		return err
	}
	defer ln.Close()
	s := rpc.Server{Handler: rpc.NewHandler(c, host, journal), Peers: rpc.KernelPeer{}, Timeout: *timeout, MaxConnections: *maxConn}
	owner, err := auth.Load(*credentials)
	if errors.Is(err, os.ErrNotExist) && *credentials == credentialsPath {
		log.Print("owner not enrolled; Tier 2 disabled")
		return s.Serve(ctx, ln)
	}
	if err != nil {
		return err
	}
	statePath := *stateFile
	if statePath == "" {
		if *auditPath == "/var/log/agent-broker/audit.jsonl" {
			statePath = "/var/lib/agent-broker/owner-auth-state.json"
		} else {
			statePath = filepath.Join(filepath.Dir(*auditPath), "owner-auth-state.json")
		}
	}
	for _, private := range []string{*authSocket, *credentials, statePath} {
		rel, err := filepath.Rel(filepath.Dir(*socket), private)
		if err != nil || filepath.IsLocal(rel) {
			return errors.New("approval listener, credentials and state must be outside the published RPC directory")
		}
	}
	store, err := auth.Open(owner, statePath, journal.Append, now)
	if err != nil {
		return err
	}
	defer store.Close()
	s.Handler.Approvals = store
	s.Handler.PrepareTier2 = prepareTier2
	browser, err := httpauth.New(store)
	if err != nil {
		return err
	}
	if *authGID == -1 {
		group, err := user.LookupGroup("caddy")
		if err != nil {
			return err
		}
		*authGID, err = strconv.Atoi(group.Gid)
		if err != nil {
			return err
		}
	}
	authListener, err := rpc.Listen(*authSocket, *authGID, *lock+".auth")
	if err != nil {
		return err
	}
	defer authListener.Close()
	httpServer := &http.Server{Handler: browser, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	authDone := make(chan error, 1)
	go func() {
		err := httpServer.Serve(authListener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		authDone <- err
		done()
	}()
	err = s.Serve(ctx, ln)
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(err, httpServer.Shutdown(shutdown), <-authDone)
}

func main() {
	if err := run(os.Args[1:], time.Now, ops.PrepareTier2); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
