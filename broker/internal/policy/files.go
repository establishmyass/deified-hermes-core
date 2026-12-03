package policy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// CheckHostDir requires a private final directory and trusted ancestors so a
// socket peer cannot swap a checked path. Allow sticky /tmp as an ancestor.
func CheckHostDir(path string, owner int) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("expected a clean absolute directory: %q", path)
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		uid := int(st.Sys().(*syscall.Stat_t).Uid)
		if !st.IsDir() || (uid != owner && uid != 0) ||
			(st.Mode().Perm()&0022 != 0 && !(dir != path && uid == 0 && st.Mode()&os.ModeSticky != 0)) {
			return fmt.Errorf("untrusted directory %q", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

func readHostFile(path string, insecure bool, maxSize int64) ([]byte, error) {
	if !insecure {
		if err := CheckHostDir(filepath.Dir(path), 0); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || (!insecure && (stat.Uid != 0 || stat.Gid != 0 || st.Mode().Perm()&0137 != 0)) {
		return nil, fmt.Errorf("%q must be a root:root regular file with permissions 0640 or stricter", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("host file %q too large", path)
	}
	return data, nil
}
