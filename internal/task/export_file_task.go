package task

import (
	"context"
	"fmt"

	"github.com/devsec-audit/devsec-audit/internal/export"
	"github.com/devsec-audit/devsec-audit/internal/report"
)

// export_file writes the report as indented JSON to disk.
func init() { Register("export_file", exportFileTask{}) }

type exportFileTask struct{}

// Run writes the report as indented JSON to `path`.
func (exportFileTask) Run(ctx context.Context, rep *report.Report, params map[string]any) error {
	path := text(params, "path")
	if path == "" {
		return fmt.Errorf("export_file: missing %q param", "path")
	}
	return export.File(ctx, rep, path)
}
