package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestChainDetectsEditsAndSuffixLossAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"host.metrics", "audit.tail", "container.list"} {
		if err = l.Append(Event{Method: method, Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if err = VerifyChain(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0640 {
		t.Fatalf("log mode: %v %v", st, err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(good, []byte("\n"))
	for desc, bad := range map[string][]byte{
		"edited byte":    bytes.Replace(good, []byte("metrics"), []byte("metrIcs"), 1),
		"missing first":  bytes.Join(lines[1:], nil),
		"missing middle": bytes.Join([][]byte{lines[0], lines[2]}, nil),
		"missing last":   bytes.Join(lines[:2], nil),
		"cleared":        {}, "missing LF": good[:len(good)-1],
		"reordered":  bytes.Join([][]byte{lines[0], lines[2], lines[1]}, nil),
		"whitespace": bytes.Replace(good, []byte("{"), []byte("{ "), 1),
	} {
		t.Run(desc, func(t *testing.T) {
			if err := os.WriteFile(path, bad, 0640); err != nil {
				t.Fatal(err)
			}
			if err := VerifyChain(path); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("verify: %v", err)
			}
			if l, err := Open(path); err == nil {
				l.Close()
				t.Fatal("opened corrupt audit")
			}
		})
	}
	if err = os.WriteFile(path, good, 0640); err != nil {
		t.Fatal(err)
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Append(Event{Method: "systemd.restart", Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	tail, err := l.Tail(context.Background(), 2, 65536)
	if err != nil || !tail.ChainOK || len(tail.Entries) != 2 || tail.Entries[0].Seq != 3 || tail.Entries[1].Seq != 4 {
		t.Fatalf("tail: %+v %v", tail, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, bytes.Replace(data, []byte("metrics"), []byte("metrIcs"), 1), 0640); err != nil {
		t.Fatal(err)
	}
	tail, err = l.Tail(context.Background(), 2, 65536)
	if err != nil || tail.ChainOK || len(tail.Entries) != 0 {
		t.Fatalf("tail exposed unverified entries: %+v %v", tail, err)
	}
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(path); err == nil {
		t.Fatal("accepted missing checkpoint")
	}
}

func TestConcurrentWritersAndVerifiedSnapshots(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if other, err := Open(l.file.Name()); err == nil {
		other.Close()
		t.Fatal("second writer acquired log")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if err := l.Append(Event{Decision: "allow"}); err != nil {
					t.Error(err)
					return
				}
				tail, err := l.Tail(context.Background(), 3, 65536)
				if err != nil || !tail.ChainOK {
					t.Errorf("tail integrity: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	tail, err := l.Tail(context.Background(), 200, 65536)
	if err != nil || len(tail.Entries) != 32 || !tail.ChainOK {
		t.Fatalf("entries: %d, %v", len(tail.Entries), err)
	}
}
