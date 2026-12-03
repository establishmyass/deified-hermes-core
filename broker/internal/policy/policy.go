package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const ManagedLabel = "managed-by=deified-agent"

var (
	ErrDenied = errors.New("POLICY_DENIED")
	unitRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(service|timer|socket)$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	labelRE   = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._/-]*)=([a-zA-Z0-9][a-zA-Z0-9._-]*)$`)
)

type Preset struct {
	Path             string `json:"path"`
	AllowedArgsRegex string `json:"allowed_args_regex"`
	TimeoutSec       int    `json:"timeout_sec"`
	args             *regexp.Regexp
}

// Config uses the JSON subset of YAML 1.2 to keep the privileged binary dependency-free.
type Config struct {
	Tier1KeyFile string            `json:"tier1_hmac_key_file"`
	PeerUIDs     []uint32          `json:"allowed_peer_uids"`
	PeerGIDs     []uint32          `json:"allowed_peer_gids"`
	Members      []string          `json:"tier0_allowed_members"`
	Units        []string          `json:"tier1_allowed_units"`
	Label        string            `json:"tier1_container_label"`
	Presets      map[string]Preset `json:"tier1_preset_scripts"`
	Proxy        []string          `json:"proxy_reload_command"`
	principalKey []byte
}

func Load(path string, insecure bool) (*Config, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("expected an absolute policy path")
	}
	data, err := readHostFile(path, insecure, 1<<20)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if path := c.Tier1KeyFile; path != "" {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || (!insecure && filepath.Dir(path) != "/etc/agent-broker") {
			return nil, errors.New("expected tier1_hmac_key_file under /etc/agent-broker")
		}
		c.principalKey, err = readHostFile(path, insecure, 32)
		if err != nil {
			return nil, err
		}
		if len(c.principalKey) != 32 {
			return nil, errors.New("principal tokens require a 32-byte HMAC key")
		}
	}
	if insecure {
		return c, nil
	}
	paths := []string{}
	if len(c.Proxy) > 0 {
		paths = append(paths, c.Proxy[0])
	}
	for _, preset := range c.Presets {
		paths = append(paths, preset.Path)
	}
	for _, path := range paths {
		if err := CheckHostDir(filepath.Dir(path), 0); err != nil {
			return nil, err
		}
		st, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0100 == 0 {
			return nil, fmt.Errorf("unsafe host executable %q", path)
		}
	}
	return c, nil
}

func Parse(data []byte) (*Config, error) {
	if err := checkValue(json.NewDecoder(bytes.NewReader(data)), 0, false); err != nil {
		return nil, err
	}
	c := Config{Label: ManagedLabel}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing policy data")
	}
	if len(c.PeerUIDs) == 0 || len(c.PeerGIDs) == 0 {
		return nil, errors.New("both peer allowlists are required")
	}
	if strings.HasPrefix(c.Label, "managed-by=") && c.Label != ManagedLabel {
		return nil, errors.New("cannot override " + ManagedLabel)
	}
	if !labelRE.MatchString(c.Label) {
		return nil, errors.New("expected container label key=value")
	}
	for _, unit := range c.Units {
		if !validUnit(unit) {
			return nil, fmt.Errorf("invalid allowed unit %q", unit)
		}
	}
	for _, member := range c.Members {
		if !nameRE.MatchString(member) {
			return nil, errors.New("invalid member ID")
		}
	}
	if len(c.Proxy) > 0 && !directExecutable(c.Proxy[0]) {
		return nil, errors.New("invalid proxy executable")
	}
	for _, arg := range c.Proxy {
		if strings.ContainsRune(arg, 0) {
			return nil, errors.New("NUL in proxy argv")
		}
	}
	for name, preset := range c.Presets {
		if !nameRE.MatchString(name) || !directExecutable(preset.Path) || preset.TimeoutSec < 1 || preset.TimeoutSec > 300 || preset.AllowedArgsRegex == "" {
			return nil, fmt.Errorf("invalid preset %q", name)
		}
		re, err := regexp.Compile("^(?:" + preset.AllowedArgsRegex + ")$")
		if err != nil {
			return nil, fmt.Errorf("preset %q: %w", name, err)
		}
		preset.args = re
		c.Presets[name] = preset
	}
	return &c, nil
}

// encoding/json otherwise accepts duplicate keys, case-folded field names and
// null integer array elements (which silently grant UID/GID zero).
func checkValue(d *json.Decoder, depth int, presetNames bool) error {
	if depth > 4 {
		return errors.New("unexpected policy nesting")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case nil:
		return errors.New("null policy value")
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			k, ok := key.(string)
			if err != nil || !ok || seen[k] || (!presetNames && strings.ToLower(k) != k) {
				return errors.New("invalid or duplicate policy key")
			}
			seen[k] = true
			if err := checkValue(d, depth+1, depth == 0 && k == "tier1_preset_scripts"); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := checkValue(d, depth+1, false); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func directExecutable(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return false
	}
	switch filepath.Base(path) {
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "fish":
		return false
	}
	return true
}

func validUnit(s string) bool { return unitRE.MatchString(s) && !strings.Contains(s, "..") }

func (c *Config) AllowsPeer(uid, gid uint32) bool {
	return slices.Contains(c.PeerUIDs, uid) && slices.Contains(c.PeerGIDs, gid)
}

// Fields names the complete operation-specific parameter surface. Metadata is shared.
type Method struct {
	Tier   int
	Fields []string
}

var methods = map[string]Method{
	"host.metrics": {0, nil}, "systemd.status": {0, []string{"unit"}},
	"systemd.logs": {0, []string{"unit", "max_lines"}}, "audit.tail": {0, []string{"max_lines"}},
	"container.list": {0, nil}, "container.logs": {0, []string{"id", "max_lines"}},
	"systemd.restart": {1, []string{"unit"}}, "container.start": {1, []string{"id"}},
	"container.stop": {1, []string{"id"}}, "container.restart": {1, []string{"id"}},
	"container.deploy": {1, []string{"stack"}}, "proxy.reload": {1, nil}, "script.run": {1, []string{"preset_name", "args"}},
	"host.exec": {2, nil}, "host.file_patch": {2, nil}, "firewall.apply": {2, nil}, "systemd.unit_write": {2, nil},
}

func Lookup(name string) (Method, bool) { m, ok := methods[name]; return m, ok }

type Params struct {
	Actor     string
	Role      string
	Workspace string
	Unit      string
	ID        string
	Lines     int
	Preset    string
	Args      []string
}

func (c *Config) Authorize(name string, p Params, requestID json.RawMessage, token string) error {
	m, ok := Lookup(name)
	if !ok || m.Tier >= 2 || !nameRE.MatchString(p.Actor) || !nameRE.MatchString(p.Workspace) ||
		(p.Role != "owner" && !(m.Tier == 0 && p.Role == "member" && slices.Contains(c.Members, p.Actor))) {
		return ErrDenied
	}
	switch name {
	case "systemd.status", "systemd.logs", "systemd.restart":
		if !validUnit(p.Unit) || (m.Tier == 1 && !slices.Contains(c.Units, p.Unit)) {
			return ErrDenied
		}
	case "container.logs", "container.start", "container.stop", "container.restart":
		if !nameRE.MatchString(p.ID) || strings.Contains(p.ID, "..") {
			return ErrDenied
		}
	case "container.deploy":
		// Contract A reserves this method. WP-05 has no deploy allowlist.
		return ErrDenied
	case "proxy.reload":
		if len(c.Proxy) == 0 {
			return ErrDenied
		}
	case "script.run":
		preset, ok := c.Presets[p.Preset]
		if !ok || len(p.Args) > 64 {
			return ErrDenied
		}
		for _, arg := range p.Args {
			if len(arg) > 1024 || strings.ContainsRune(arg, 0) || !preset.args.MatchString(arg) {
				return ErrDenied
			}
		}
	}
	if !c.validPrincipalToken(token, requestID, name, p) {
		return ErrDenied
	}
	if name == "audit.tail" && (p.Lines < 1 || p.Lines > 200) {
		return ErrDenied
	}
	if (name == "systemd.logs" || name == "container.logs") && (p.Lines < 1 || p.Lines > 500) {
		return ErrDenied
	}
	return nil
}
