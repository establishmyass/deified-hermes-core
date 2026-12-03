package policy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPolicy(t *testing.T) {
	example, err := os.ReadFile("../../policy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.yaml")
	keyPath := filepath.Join(filepath.Dir(path), "tier1.hmac")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	example = bytes.ReplaceAll(example, []byte("/etc/agent-broker/tier1.hmac"), []byte(keyPath))
	if err = os.WriteFile(path, example, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path, false); err == nil {
		t.Fatal("accepted world-writable policy")
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AllowsPeer(10000, 10000) || c.AllowsPeer(10001, 10000) || c.AllowsPeer(10000, 10001) {
		t.Fatal("peer UID and GID must both match")
	}
	link := path + ".link"
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(link, true); err == nil {
		t.Fatal("followed symlink")
	}
}

func TestInvalidPolicyFailsAtStartup(t *testing.T) {
	for _, extra := range []string{
		`"tier1_allowed_units":["x..y.service"]`, `"tier1_container_label":"unscoped"`, `"tier1_container_label":"managed-by=other"`,
		`"tier1_preset_scripts":{"p":{"path":"/opt/p","allowed_args_regex":"[" ,"timeout_sec":1}}`,
		`"tier1_preset_scripts":{"p":{"path":"/opt/p","allowed_args_regex":"x"}}`,
		`"tier1_preset_scripts":{"p":{"path":"../p","allowed_args_regex":"x","timeout_sec":2}}`,
		`"proxy_reload_command":["/bin/bash","-c","test"]`, `"extra":true`,
		`"allowed_peer_uids":[2]`, `"allowed_peer_gids":[null]`, `"TIER1_ALLOWED_UNITS":[]`,
	} {
		if _, err := Parse([]byte(`{"allowed_peer_uids":[1],"allowed_peer_gids":[1],` + extra + `}`)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	for _, p := range []string{`{"allowed_peer_uids":[null],"allowed_peer_gids":[1]}`, `{"allowed_peer_uids":[1]}`, `{}{}`} {
		if _, err := Parse([]byte(p)); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}

func TestTier1KeyMustLoadFromRegularFile(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "policy.yaml")
	key := filepath.Join(dir, "key")
	setKey := func(path string) {
		data := fmt.Sprintf(`{"allowed_peer_uids":[1],"allowed_peer_gids":[1],"tier1_hmac_key_file":%q}`, path)
		if err := os.WriteFile(config, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setKey(key)
	for _, size := range []int{0, 31, 33} {
		if err := os.WriteFile(key, make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(config, true); err == nil {
			t.Fatalf("loaded %d-byte key", size)
		}
	}
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, key+".link"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{key + ".link", dir, key + ".missing", "relative"} {
		setKey(path)
		if _, err := Load(config, true); err == nil {
			t.Fatalf("loaded unsafe key path %q", path)
		}
	}
}

func TestDeployPolicyExampleParses(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "policy.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("deploy/policy.example.yaml failed Parse: %v", err)
	}
	if cfg.Label != ManagedLabel || len(cfg.PeerUIDs) == 0 || len(cfg.PeerGIDs) == 0 {
		t.Fatalf("unexpected parsed deploy policy: %+v", cfg)
	}
}
