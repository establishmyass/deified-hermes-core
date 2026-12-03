package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

func TestSocketDirectoryReconnect(t *testing.T) {
	if os.Getenv("WP05_RECONNECT_CLIENT") == "1" {
		// The same process keeps its directory (and mount) for both calls.
		tokens := json.NewDecoder(os.Stdin)
		for generation := 1; generation <= 2; generation++ {
			var token string
			if err := tokens.Decode(&token); err != nil {
				t.Fatal(err)
			}
			c := (fixture{path: "broker.sock"}).connect(t)
			resp := c.send(t, generation, "host.metrics", map[string]any{"actor_role": "owner", "actor_user_id": "usr", "workspace_id": "ws", "principal_token": token}, 0)
			c.Close()
			if resp.Result != float64(generation) {
				t.Fatalf("wrong server: %v", resp.Result)
			}
		}
		return
	}
	for _, mode := range []string{"directory", "read-only-bind"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			socket := filepath.Join(dir, "broker.sock")
			log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { log.Close() })
			firstCall := make(chan struct{})
			lockPath := privateLockFile(t)
			p, key := fixturePolicy(t)
			start := func(generation int) func() {
				host := testOps(func(context.Context, string, policy.Params) (ops.Action, error) {
					return func(context.Context) (any, error) {
						if generation == 1 {
							close(firstCall)
						}
						return generation, nil
					}, nil
				})
				return serve(t, socket, lockPath, Server{Handler: NewHandler(p, host, log), Peers: KernelPeer{}, Timeout: time.Second, MaxConnections: 1})
			}
			stop := start(1)
			// Pin the original inode so the filesystem cannot recycle its number.
			old := filepath.Join(t.TempDir(), "old.sock")
			if err := os.Link(socket, old); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			const testFlag = "-test.run=^TestSocketDirectoryReconnect$"
			cmd := exec.CommandContext(ctx, exe, testFlag)
			cmd.Dir = dir
			if mode == "read-only-bind" {
				if err := exec.CommandContext(ctx, "unshare", "-Ur", "-m", "--propagation", "private", "true").Run(); err != nil {
					t.Skipf("private user/mount namespaces unavailable: %v", err)
				}
				const mountClient = `mount --bind "$1" "$2" && mount -o remount,bind,ro "$2" && cd "$2" && exec "$3" "$4"`
				cmd = exec.CommandContext(ctx, "unshare", "-Ur", "-m", "--propagation", "private", "sh", "-ec", mountClient, "client", dir, t.TempDir(), exe, testFlag)
			}
			cmd.Env = append(os.Environ(), "WP05_RECONNECT_CLIENT=1")
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				stdin.Close()
				cancel()
				if cmd.ProcessState == nil {
					cmd.Wait()
				}
			}()
			sendToken := func(id string) {
				params := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws"}
				if err := json.NewEncoder(stdin).Encode(principalToken(key, id, "host.metrics", params, time.Now().Unix()+60)); err != nil {
					t.Fatal(err)
				}
			}
			sendToken("1")
			select {
			case <-firstCall:
			case <-ctx.Done():
				cmd.Wait()
				t.Fatalf("client never reached first server: %s", output.String())
			}
			stop()
			start(2)
			before, err := os.Stat(old)
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(socket)
			if err != nil || os.SameFile(before, after) {
				t.Fatal("expected a fresh socket inode", err)
			}
			sendToken("2")
			if err := cmd.Wait(); err != nil {
				t.Fatalf("client: %v %s", err, output.String())
			}
		})
	}
}

func TestSocketDirectoryLockDoesNotPreventStartupOrRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	public, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	if err := syscall.Flock(int(public.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	lockPath := privateLockFile(t)
	nested := filepath.Join(dir, "private")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if l, err := Listen(path, os.Getgid(), filepath.Join(nested, "broker.lock")); err == nil {
		l.Close()
		t.Fatal("accepted startup lock beneath the mounted directory")
	}
	for generation := 1; generation <= 2; generation++ {
		l, err := Listen(path, os.Getgid(), lockPath)
		if err != nil {
			t.Fatalf("start %d: %v", generation, err)
		}
		// A different socket still contends on the same private lock.
		if other, err := Listen(filepath.Join(dir, "other"), os.Getgid(), lockPath); !errors.Is(err, syscall.EWOULDBLOCK) {
			if other != nil {
				other.Close()
			}
			l.Close()
			t.Fatalf("second listener with the same private lock: %v", err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
