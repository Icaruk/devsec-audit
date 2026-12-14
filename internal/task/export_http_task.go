package task

import (
	"context"
	"fmt"

	"github.com/devsec-audit/devsec-audit/internal/export"
	"github.com/devsec-audit/devsec-audit/internal/report"
)

// export_http posts the report as JSON to an API.
func init() { Register("export_http", exportHTTPTask{}) }

type exportHTTPTask struct{}

// Run POSTs (by default) the report as JSON to `url`.
func (exportHTTPTask) Run(ctx context.Context, rep *report.Report, params map[string]any) error {
	url := text(params, "url")
	if url == "" {
		return fmt.Errorf("export_http: missing %q param", "url")
	}
	return export.HTTP(ctx, rep, url, text(params, "method"))
}
