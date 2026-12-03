package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"agent-broker/internal/policy"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"
const MaxTailBytes = 64 << 10
const maxRecord = 16 << 10

var ErrIntegrity = errors.New("audit chain integrity failure")

type Event struct {
	RequestID string `json:"request_id"`
	Actor     string `json:"actor_user_id"`
	Role      string `json:"actor_role"`
	Workspace string `json:"workspace_id"`
	Method    string `json:"method"`
	Tier      int    `json:"tier"`
	Target    string `json:"target"`
	Decision  string `json:"decision"`
	ErrorCode int    `json:"error_code"`
}

type Payload struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp_utc"`
	Event
	PrevHash string `json:"prev_hash"`
}
type Record struct {
	Payload
	Hash string `json:"entry_hash"`
}

// Canonical encoding is compact encoding/json in Payload field order, without LF or entry_hash.
func digest(p Payload) string {
	data, _ := json.Marshal(p) // Payload contains only strings and integers.
	h := sha256.New()
	io.WriteString(h, p.PrevHash)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type Log struct {
	mu     sync.Mutex
	file   *os.File
	inode  os.FileInfo
	seq    uint64
	head   string
	size   int64
	failed error
}

// The checkpoint lives beside the log in the host-only directory. An
// interrupted checkpoint update fails closed and requires host reconciliation.
func checkpoint(path, head string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".audit-head-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(head + "\n"); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path+".head"); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func Open(path string) (*Log, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("expected an absolute audit path")
	}
	if err := policy.CheckHostDir(filepath.Dir(path), os.Geteuid()); err != nil {
		return nil, err
	}
	flags := os.O_APPEND | os.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0)
	fresh := errors.Is(err, os.ErrNotExist)
	if fresh {
		if _, err := os.Lstat(path + ".head"); !errors.Is(err, os.ErrNotExist) {
			return nil, ErrIntegrity
		}
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0640)
	}
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			f.Close()
		}
	}()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0137 != 0 {
		return nil, errors.New("unsafe audit log")
	}
	if fresh {
		if err := f.Chmod(0640); err != nil {
			return nil, err
		}
		if err := checkpoint(path, genesis); err != nil {
			return nil, err
		}
	}
	last, _, err := verifyFile(path, 0)
	if err != nil {
		return nil, err
	}
	ready = true
	return &Log{file: f, inode: st, seq: last.Seq, head: last.Hash, size: st.Size()}, nil
}

func (l *Log) Append(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return l.failed
	}
	st, err := os.Stat(l.file.Name())
	if err != nil {
		return err
	}
	head, err := readHead(l.file.Name())
	if err != nil {
		return err
	}
	if !os.SameFile(st, l.inode) || st.Size() != l.size || head != l.head {
		return ErrIntegrity
	}
	p := Payload{Seq: l.seq + 1, Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Event: e, PrevHash: l.head}
	r := Record{Payload: p, Hash: digest(p)}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(line)+1 >= maxRecord {
		return errors.New("audit event too large")
	}
	line = append(line, '\n')
	if _, err = l.file.Write(line); err == nil {
		err = l.file.Sync()
	}
	if err == nil {
		err = checkpoint(l.file.Name(), r.Hash)
	}
	if err != nil {
		l.failed = err
		return err
	}
	l.seq, l.head, l.size = r.Seq, r.Hash, l.size+int64(len(line))
	return nil
}

func (l *Log) Close() error { return l.file.Close() }

func readHead(path string) (string, error) {
	f, err := os.OpenFile(path+".head", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil {
		return "", err
	}
	if len(data) != 65 || data[64] != '\n' {
		return "", ErrIntegrity
	}
	return string(data[:64]), nil
}

func walk(ctx context.Context, src io.Reader, head string, n int) (Record, []Record, error) {
	r := bufio.NewReaderSize(src, maxRecord)
	last := Record{Hash: genesis}
	tail := make([]Record, 0, n)
	for {
		if err := ctx.Err(); err != nil {
			return Record{}, nil, err
		}
		line, err := r.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return Record{}, nil, fmt.Errorf("%w: incomplete record %d: %v", ErrIntegrity, last.Seq+1, err)
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil || rec.Seq != last.Seq+1 || rec.PrevHash != last.Hash || rec.Hash != digest(rec.Payload) {
			return Record{}, nil, fmt.Errorf("%w at record %d", ErrIntegrity, last.Seq+1)
		}
		canonical, _ := json.Marshal(rec)
		if !bytes.Equal(canonical, line[:len(line)-1]) {
			return Record{}, nil, ErrIntegrity
		}
		last = rec
		if len(tail) < n {
			tail = append(tail, rec)
		} else if n > 0 {
			tail[(rec.Seq-1)%uint64(n)] = rec
		}
	}
	if last.Hash != head {
		return Record{}, nil, ErrIntegrity
	}
	if n > 0 && last.Seq > uint64(n) {
		start := int(last.Seq % uint64(n))
		tail = append(tail[start:], tail[:start]...)
	}
	return last, tail, nil
}

func verifyFile(path string, n int) (Record, []Record, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Record{}, nil, err
	}
	defer f.Close()
	head, err := readHead(path)
	if err != nil {
		return Record{}, nil, err
	}
	return walk(context.Background(), f, head, n)
}

// VerifyChain verifies a quiescent log and its durable high-water mark.
func VerifyChain(path string) error { _, _, err := verifyFile(path, 0); return err }

type Tail struct {
	Entries   []Record `json:"entries"`
	ChainOK   bool     `json:"chain_ok"`
	Truncated bool     `json:"truncated"`
}

func (l *Log) Tail(ctx context.Context, n, budget int) (Tail, error) {
	if n < 1 || n > 200 {
		return Tail{}, errors.New("invalid tail size")
	}
	// Capture the file length and checkpoint together. A long verification
	// pass must not block other connections from recording their decisions.
	l.mu.Lock()
	path := l.file.Name()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	size := l.size
	head, headErr := readHead(path)
	matches := head == l.head
	if err == nil {
		var st os.FileInfo
		st, err = f.Stat()
		matches = matches && err == nil && os.SameFile(st, l.inode) && st.Size() == size
	}
	l.mu.Unlock()
	if f != nil {
		defer f.Close()
	}
	if err != nil {
		return Tail{}, err
	}
	if headErr != nil {
		return Tail{}, headErr
	}
	if !matches {
		return Tail{Entries: []Record{}}, nil
	}
	_, rows, err := walk(ctx, io.NewSectionReader(f, 0, size), head, n)
	if errors.Is(err, ErrIntegrity) {
		return Tail{Entries: []Record{}}, nil
	}
	if err != nil {
		return Tail{}, err
	}
	result := Tail{Entries: []Record{}, ChainOK: true}
	empty, _ := json.Marshal(result)
	remaining := min(budget, MaxTailBytes) - len(empty)
	if remaining < 0 {
		return Tail{}, errors.New("tail budget too small")
	}
	for i := len(rows) - 1; i >= 0; i-- {
		entry, _ := json.Marshal(rows[i])
		if i < len(rows)-1 {
			remaining--
		} // comma between entries
		remaining -= len(entry)
		if remaining < 0 {
			rows = rows[i+1:]
			result.Truncated = true
			break
		}
	}
	result.Entries = rows
	return result, nil
}
