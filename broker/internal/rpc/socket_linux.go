package rpc

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"agent-broker/internal/policy"
)

type Listener struct {
	*net.UnixListener
	lock  *os.File
	path  string
	inode os.FileInfo
	once  sync.Once
	err   error
}

// Keep the lock inode stable across restarts and outside the published socket tree.
func startupLock(path, socketDir string) (*os.File, error) {
	parent := filepath.Dir(path)
	rel, err := filepath.Rel(socketDir, path)
	if err != nil || filepath.Clean(path) != path || filepath.IsLocal(rel) {
		return nil, errors.New("startup lock must be outside the socket directory")
	}
	if err := policy.CheckHostDir(parent, os.Geteuid()); err != nil {
		return nil, err
	}
	st, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errors.New("startup lock requires a broker-owned 0700 directory")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	st, err = f.Stat()
	if err == nil {
		stat := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
			err = errors.New("unsafe startup lock file")
		} else {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func Listen(path string, gid int, lockPath string) (*Listener, error) {
	parent := filepath.Dir(path)
	if filepath.Clean(path) != path || len(path) >= 108 || gid < 0 || uint64(gid) >= 1<<32-1 {
		return nil, errors.New("invalid Unix socket path or GID")
	}
	if err := policy.CheckHostDir(parent, os.Geteuid()); err != nil {
		return nil, err
	}
	lock, err := startupLock(lockPath, parent)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()
	dir, err := os.Open(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	old, err := os.Lstat(path)
	if err == nil {
		if old.Mode()&os.ModeSocket == 0 || int(old.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return nil, errors.New("refusing to replace non-owned socket or non-socket")
		}
		probe, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			probe.Close()
			return nil, errors.New("socket already active")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// Publish only after setting ownership and permissions. Even a permissive
	// process umask cannot expose the pre-chmod socket to a peer.
	stage, err := os.MkdirTemp(parent, ".b")
	if err != nil {
		return nil, err
	}
	defer os.Remove(stage)
	tmp := filepath.Join(stage, "s")
	// Use the pinned directory FD so staging fits sun_path even when the
	// requested public pathname is already at the Linux length limit.
	bindPath := filepath.Join("/proc/self/fd", strconv.FormatUint(uint64(dir.Fd()), 10), filepath.Base(stage), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: bindPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	defer os.Remove(tmp)
	defer func() {
		if !ready {
			ln.Close()
		}
	}()
	if err = os.Chown(tmp, -1, gid); err != nil {
		return nil, err
	}
	if err = os.Chmod(tmp, 0660); err != nil {
		return nil, err
	}
	st, err := os.Lstat(tmp)
	if err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return nil, err
	}
	ready = true
	return &Listener{UnixListener: ln, lock: lock, path: path, inode: st}, nil
}

func (l *Listener) Close() error {
	l.once.Do(func() {
		l.err = l.UnixListener.Close()
		if st, err := os.Lstat(l.path); err == nil && os.SameFile(st, l.inode) {
			l.err = errors.Join(l.err, os.Remove(l.path))
		}
		l.err = errors.Join(l.err, l.lock.Close())
	})
	return l.err
}

type PeerChecker interface {
	Credentials(*net.UnixConn) (uint32, uint32, error)
}
type KernelPeer struct{}

func (KernelPeer) Credentials(conn *net.UnixConn) (uint32, uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || sockErr != nil {
		return 0, 0, errors.Join(err, sockErr)
	}
	return cred.Uid, cred.Gid, nil
}
