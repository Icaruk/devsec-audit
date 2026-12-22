package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "devsec-audit", "config.yaml")

	got, created, err := createAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if !created || got != path {
		t.Fatalf("got %q created=%v", got, created)
	}
	// The written file must load as a valid config, not just exist.
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("the template does not load: %v", err)
	}
	if len(cfg.Pipeline) == 0 || cfg.Pipeline[0].Type != "audit" {
		t.Errorf("unexpected template: %+v", cfg)
	}
}

// Never clobber: a second call leaves the user's edits alone.
func TestCreateAtNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("extract:\n  ecosystems: [npm]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, created, err := createAt(path); err != nil || created {
		t.Fatalf("created=%v err=%v, want created=false", created, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "extract:\n  ecosystems: [npm]\n" {
		t.Errorf("the file was modified: %q", b)
	}
}

// A 0-byte file is a broken creation (interrupted write), not a user choice:
// createAt heals it with the template.
func TestCreateAtHealsEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, created, err := createAt(path); err != nil || !created {
		t.Fatalf("created=%v err=%v, want created=true", created, err)
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		t.Fatalf("file not healed: %v (%d bytes)", err, len(b))
	}
}

// The embedded template and the example in the repo root are the same thing
// for two audiences; keep them identical or the docs lie.
func TestTemplateMatchesExample(t *testing.T) {
	example, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(example) != string(template) {
		t.Error("internal/config/template.yaml and config.example.yaml differ")
	}
}

// The schema must declare every top-level config key we parse, or editors
// flag valid configs as errors (additionalProperties: false).
func TestSchemaDeclaresCache(t *testing.T) {
	var top struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schema, &top); err != nil {
		t.Fatal(err)
	}
	if _, ok := top.Properties["cache"]; !ok {
		t.Error("the schema does not declare the cache property")
	}
}

// The embedded schema is the one in the repo root: one source of truth, two
// audiences (editors via the sibling copy, users via the binary).
func TestSchemaMatchesRoot(t *testing.T) {
	root, err := os.ReadFile(filepath.Join("..", "..", "config.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(root) != string(schema) {
		t.Error("internal/config/schema.json and config.schema.json differ")
	}
}

// CreateDefault resolves the real user config dir; redirect it so the test
// does not touch the machine's actual config. It must write BOTH files and be
// idempotent for the config, while always refreshing the schema sibling.
func TestCreateDefault(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"AppData", "APPDATA", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"} {
		t.Setenv(k, dir)
	}

	path, created, err := CreateDefault()
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatalf("nothing created; path=%q", path)
	}
	if !strings.HasPrefix(path, dir) {
		t.Errorf("wrote outside the redirected config dir: %s", path)
	}
	if _, err := Load(path); err != nil {
		t.Errorf("what it wrote does not load: %v", err)
	}
	// os.UserConfigDir() must be resolved AFTER the env redirect: on darwin it
	// is $HOME/Library/Application Support, on Windows %APPDATA%.
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(cfgDir, "devsec-audit", "config.schema.json"))
	if err != nil || string(got) != string(schema) {
		t.Errorf("schema sibling missing or different: %v", err)
	}

	if _, created2, err := CreateDefault(); err != nil || created2 {
		t.Errorf("second call: created=%v err=%v, want created=false", created2, err)
	}
}
