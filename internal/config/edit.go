package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xeipuuv/gojsonschema"
	"gopkg.in/yaml.v3"
)

// Validate checks YAML syntax, the config rules (cache ttl, ...) and the JSON
// Schema, and returns one human string per problem. Empty means clean.
func Validate(data []byte) []string {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return []string{err.Error()}
	}
	var errs []string
	if _, err := cfg.CacheTTL(); err != nil {
		errs = append(errs, fmt.Errorf("cache.ttl: %w", err).Error())
	}

	// Schema: yaml -> json (yaml.v3 scalars are JSON-compatible) and validate
	// against the embedded config.schema.json. additionalProperties:false
	// turns unknown keys and wrong enums into errors here.
	raw := map[string]any{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return append(errs, err.Error())
	}
	jsonBytes, err := json.Marshal(raw)
	if err != nil {
		return append(errs, err.Error())
	}
	result, err := gojsonschema.Validate(gojsonschema.NewBytesLoader(schema), gojsonschema.NewBytesLoader(jsonBytes))
	if err != nil {
		return append(errs, err.Error())
	}
	for _, e := range result.Errors() {
		errs = append(errs, e.String())
	}
	return errs
}

// WriteFile validates and then writes atomically (temp + rename). The file is
// never touched when there are validation problems.
func WriteFile(path string, data []byte) error {
	if errs := Validate(data); len(errs) > 0 {
		return fmt.Errorf("the config has %d problems:\n- %s", len(errs), strings.Join(errs, "\n- "))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
