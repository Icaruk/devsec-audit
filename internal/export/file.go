// Package export ships the report to external sinks. Each sink is its own
// file and its own function; a pipeline stage is one export target.
package export

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// File writes the report as indented JSON to path, creating its directory.
func File(_ context.Context, rep *report.Report, path string) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
