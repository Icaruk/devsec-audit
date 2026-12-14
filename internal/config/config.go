// Package config finds and loads the pipeline configuration file.
package config

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// FileName is the config file looked up in the current directory.
const FileName = "devsec-audit.yaml"

// EnvVar, when set, points at the config file and overrides discovery.
const EnvVar = "DEVSEC_AUDIT_CONFIG"

// Config is the root of the config file. Extract controls which ecosystems
// the mandatory extract stage gathers. Pipeline lists the optional stages
// that run in order after normalize.
type Config struct {
	Extract  Extract `yaml:"extract"`
	Pipeline []Step  `yaml:"pipeline"`
	Cache    Cache   `yaml:"cache"`

	// Path is the file the config was loaded from ("" for built-in defaults).
	// Not part of the YAML; it rides along in the Report as provenance.
	Path string `yaml:"-"`
}

// Extract selects the ecosystems for the mandatory extract stage.
type Extract struct {
	Ecosystems []string `yaml:"ecosystems"`
}

// Step is one optional pipeline stage.
type Step struct {
	Type   string         `yaml:"type"`
	Params map[string]any `yaml:"params"`
}

// Cache is the local audit cache.
type Cache struct {
	Enabled *bool  `yaml:"enabled"` // false = no cache at all
	TTL     string `yaml:"ttl"`     // Go duration ("6h", "0"); "" = 24h
	Path    string `yaml:"path"`    // "" = <user cache dir>/devsec-audit/osv.db
}

// CacheTTL resolves the effective TTL: 24h when nothing is set, 0 when the
// cache is disabled with `enabled: false`. DEVSEC_AUDIT_CACHE_TTL overrides
// the file for a one-off run (e.g. "0" to bypass).
func (c *Config) CacheTTL() (time.Duration, error) {
	if c.Cache.Enabled != nil && !*c.Cache.Enabled {
		return 0, nil
	}
	ttl := c.Cache.TTL
	if v := os.Getenv("DEVSEC_AUDIT_CACHE_TTL"); v != "" {
		ttl = v
	}
	if ttl == "" {
		return 24 * time.Hour, nil
	}
	return time.ParseDuration(ttl)
}

// CachePath returns the DB path: config, else DEVSEC_AUDIT_CACHE_DIR, else ""
// (the audit source then uses <user cache dir>/devsec-audit/osv.db).
func (c *Config) CachePath() string {
	if v := os.Getenv("DEVSEC_AUDIT_CACHE_DIR"); v != "" {
		return filepath.Join(v, "osv.db")
	}
	return c.Cache.Path
}

// template is the starter config the GUI writes, comments included.
//
//go:embed template.yaml
var template []byte

// schema is the JSON Schema the template references via
// ./config.schema.json; it is refreshed next to every loaded config.yaml so
// the $schema directive resolves there too.
//
//go:embed schema.json
var schema []byte

// refreshSchema writes the embedded JSON Schema next to a config named
// config.yaml, so the yaml-language-server directive resolves outside the
// repo too. Best effort: a read-only dir must not fail loading the config.
// Only fires for files actually named config.yaml, because the directive
// points at that fixed name.
func refreshSchema(cfgPath string) {
	if filepath.Base(cfgPath) != FileName {
		return
	}
	_ = os.WriteFile(filepath.Join(filepath.Dir(cfgPath), "config.schema.json"), schema, 0o644)
}

// UserDir is the folder where the app keeps its config and where
// CreateDefault writes: <user config dir>/devsec-audit.
func UserDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "devsec-audit")
}

// CreateDefault writes the starter config where discovery already looks
// (<user config dir>/devsec-audit/config.yaml) and returns its path. It never
// overwrites an existing config. The JSON Schema it references is always
// (re)written next to it, so the $schema directive resolves there too.
func CreateDefault() (path string, created bool, err error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", false, err
	}
	dir = filepath.Join(dir, "devsec-audit")
	p, created, err := createAt(filepath.Join(dir, "config.yaml"))
	if err != nil {
		return p, created, err
	}
	if err := os.WriteFile(filepath.Join(dir, "config.schema.json"), schema, 0o644); err != nil {
		return p, created, err
	}
	return p, created, nil
}

// createAt is CreateDefault with an explicit path. The write is atomic
// (temp file + rename): a half-written config must never exist. An existing
// 0-byte file is a broken creation, not a user choice, and is healed.
func createAt(path string) (string, bool, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		return path, false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, template, 0o644); err != nil {
		return "", false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", false, err
	}
	return path, true, nil
}

// Load reads and parses a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	// Fail on a bad TTL now, not silently mid-scan.
	if _, err := c.CacheTTL(); err != nil {
		return nil, fmt.Errorf("cache.ttl: %w", err)
	}
	c.Path = path
	refreshSchema(path)
	return &c, nil
}

// Default is the built-in config used when no file is found: every
// ecosystem, audited against every registered source. Omitting `sources`
// means exactly that — new sources are picked up without touching this.
func Default() *Config {
	return &Config{
		Pipeline: []Step{{
			Type: "audit",
		}},
	}
}

// Resolve finds and loads the config. First hit wins:
//
//  1. explicit path (CLI flag / GUI argument)
//  2. $DEVSEC_AUDIT_CONFIG
//  3. ./devsec-audit.yaml (current directory)
//  4. <user config dir>/devsec-audit/config.yaml
//  5. built-in defaults
//
// An explicit path or env var that cannot be read is an error. A missing
// discovered file just falls through. The returned path is "" for defaults.
func Resolve(explicit string) (string, *Config, error) {
	if explicit != "" {
		cfg, err := Load(explicit)
		return explicit, cfg, err
	}
	if p := os.Getenv(EnvVar); p != "" {
		cfg, err := Load(p)
		return p, cfg, err
	}
	candidates := []string{FileName}
	if dir, err := os.UserConfigDir(); err == nil {
		candidates = append(candidates, filepath.Join(dir, "devsec-audit", "config.yaml"))
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		cfg, err := Load(p)
		if err != nil {
			return p, nil, err
		}
		return p, cfg, nil
	}
	return "", Default(), nil
}
