package ops

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agent-broker/internal/policy"
)

// Tier2 is decoded with exact field names by RPC. PrepareTier2 only validates;
// even opening the target or resolving a program is deferred until consumption.
type Tier2 struct {
	Argv                            []string
	Cwd                             string
	Timeout                         int
	Path, Diff, Rule, Unit, Content string
}

var unitName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\.(service|socket|timer)$`)
var nftRule = regexp.MustCompile(`^(ip|ip6|inet|arp|bridge|netdev) [a-zA-Z0-9_]+ [a-zA-Z0-9_]+ [a-zA-Z0-9_ .,:/{}/!<>=-]+$`)

func cleanPath(p string) bool {
	return filepath.IsAbs(p) && p == filepath.Clean(p) && !strings.ContainsRune(p, 0)
}
func PrepareTier2(method string, p Tier2) (Action, error) {
	switch method {
	case "host.exec":
		if len(p.Argv) == 0 || p.Argv[0] == "" || !cleanPath(p.Cwd) || p.Timeout < 1 || p.Timeout > 30 {
			return nil, policy.ErrDenied
		}
		for _, arg := range p.Argv {
			if strings.ContainsRune(arg, 0) {
				return nil, policy.ErrDenied
			}
		}
		return func(ctx context.Context) (any, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Duration(p.Timeout)*time.Second)
			defer cancel()
			path := p.Argv[0]
			if !strings.ContainsRune(path, '/') {
				path = filepath.Join("/usr/bin", path)
				if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
					path = filepath.Join("/usr/sbin", p.Argv[0])
				}
			}
			cmd := exec.CommandContext(ctx, path, p.Argv[1:]...)
			cmd.Args[0] = p.Argv[0]
			cmd.Dir = p.Cwd
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
			cmd.WaitDelay = 250 * time.Millisecond
			var out limitedBuffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			err := cmd.Run()
			return Output{strings.ToValidUTF8(out.data.String(), "?"), out.truncated}, err
		}, nil
	case "host.file_patch":
		if !cleanPath(p.Path) || p.Path == "/" || p.Diff == "" {
			return nil, policy.ErrDenied
		}
		return func(ctx context.Context) (any, error) { return writeHostFile(ctx, p.Path, p.Diff, true) }, nil
	case "systemd.unit_write":
		if !unitName.MatchString(p.Unit) || strings.Contains(p.Unit, "..") || p.Content == "" || strings.ContainsRune(p.Content, 0) {
			return nil, policy.ErrDenied
		}
		return func(ctx context.Context) (any, error) {
			return writeHostFile(ctx, filepath.Join("/etc/systemd/system", p.Unit), p.Content, false)
		}, nil
	case "firewall.apply":
		if !nftRule.MatchString(p.Rule) {
			return nil, policy.ErrDenied
		}
		return func(ctx context.Context) (any, error) {
			path := "/usr/sbin/nft"
			return (Local{}).Run(ctx, false, path, append([]string{"add", "rule"}, strings.Fields(p.Rule)...)...)
		}, nil
	}
	return nil, policy.ErrDenied
}

// Apply a single unified diff by line number and exact context. Header paths
// are labels only. No patch interpreter, path directives, offsets or fuzz.
var hunk = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: [^\n]*)?\n?$`)

func fileLines(s string) []string {
	l := strings.SplitAfter(s, "\n")
	if l[len(l)-1] == "" {
		l = l[:len(l)-1]
	}
	return l
}
func patchFile(original, diff string) (string, error) {
	bad := errors.New("diff does not match a single target")
	src, d := fileLines(original), fileLines(diff)
	if len(d) >= 2 && strings.HasPrefix(d[0], "--- ") && strings.HasPrefix(d[1], "+++ ") {
		d = d[2:]
	}
	if len(d) == 0 {
		return "", bad
	}
	var out strings.Builder
	pos, newPos := 0, 0
	for len(d) > 0 {
		m := hunk.FindStringSubmatch(d[0])
		if m == nil {
			return "", bad
		}
		d = d[1:]
		nums := [4]int{}
		for i, v := range m[1:] {
			n := 1
			var err error
			if v != "" {
				n, err = strconv.Atoi(v)
			}
			if err != nil || n > 1<<24 {
				return "", bad
			}
			nums[i] = n
		}
		start, count, next, added := nums[0], nums[1], nums[2], nums[3]
		if count > 0 {
			start--
		}
		if added > 0 {
			next--
		}
		if start < pos || start > len(src) || next != newPos+start-pos {
			return "", bad
		}
		for _, s := range src[pos:start] {
			out.WriteString(s)
		}
		pos = start
		newPos = next
		for count > 0 || added > 0 {
			if len(d) == 0 || len(d[0]) < 1 {
				return "", bad
			}
			line := d[0]
			d = d[1:]
			kind, value := line[0], line[1:]
			if len(d) > 0 && strings.TrimSuffix(d[0], "\n") == `\ No newline at end of file` {
				value = strings.TrimSuffix(value, "\n")
				d = d[1:]
			}
			switch kind {
			case ' ', '-', '+':
			default:
				return "", bad
			}
			if kind != '+' {
				if count <= 0 || pos >= len(src) || src[pos] != value {
					return "", bad
				}
				count--
				pos++
			}
			if kind != '-' {
				if added <= 0 {
					return "", bad
				}
				out.WriteString(value)
				added--
				newPos++
			}
		}
	}
	for _, s := range src[pos:] {
		out.WriteString(s)
	}
	return out.String(), nil
}

func writeHostFile(ctx context.Context, path, input string, patch bool) (any, error) {
	parent := filepath.Dir(path)
	if err := policy.CheckHostDir(parent, os.Geteuid()); err != nil {
		return nil, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	var original []byte
	var st os.FileInfo
	mode := os.FileMode(0644)
	if err == nil {
		defer src.Close()
		st, err = src.Stat()
		if err != nil {
			return nil, err
		}
		stat := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || stat.Nlink != 1 || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return nil, policy.ErrDenied
		}
		mode = st.Mode().Perm()
		n, err := syscall.Listxattr(path, nil)
		if n != 0 || (err != nil && !errors.Is(err, syscall.ENOTSUP)) {
			return nil, errors.New("cannot preserve extended attributes")
		}
		original, err = io.ReadAll(io.LimitReader(src, 4<<20+1))
		if err != nil || len(original) > 4<<20 {
			return nil, errors.New("cannot read bounded host file")
		}
	} else if patch || !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if patch {
		input, err = patchFile(string(original), input)
		if err != nil {
			return nil, err
		}
	}
	temp, err := os.CreateTemp(parent, ".broker-write-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(temp.Name())
	if st != nil {
		stat := st.Sys().(*syscall.Stat_t)
		err = temp.Chown(int(stat.Uid), int(stat.Gid))
	}
	if err == nil {
		_, err = io.WriteString(temp, input)
	}
	if err == nil {
		err = temp.Chmod(mode)
	}
	if err == nil {
		err = temp.Sync()
	}
	if err = errors.Join(err, temp.Close()); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	backup := ""
	if st != nil {
		b, err := os.CreateTemp(parent, ".broker-backup-")
		if err != nil {
			return nil, err
		}
		backup = b.Name()
		_, err = b.Write(original)
		if err == nil {
			err = b.Sync()
		}
		if err = errors.Join(err, b.Close()); err != nil {
			os.Remove(backup)
			return nil, err
		}
		if err = dir.Sync(); err != nil {
			return nil, err
		}
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(st, current) || st.Sys().(*syscall.Stat_t).Ctim != current.Sys().(*syscall.Stat_t).Ctim {
			return nil, errors.New("target changed before replacement")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if st == nil {
		err = os.Link(temp.Name(), path)
	} else {
		err = os.Rename(temp.Name(), path)
	}
	if err == nil {
		err = dir.Sync()
	}
	return map[string]string{"path": path, "backup": backup}, err
}
