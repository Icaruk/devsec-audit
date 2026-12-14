package task

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/export"
	"github.com/devsec-audit/devsec-audit/internal/report"
)

// export_mysql persists the report to MySQL.
func init() { Register("export_mysql", exportMySQLTask{}) }

type exportMySQLTask struct{}

// Run persists the report to MySQL (stub).
func (exportMySQLTask) Run(ctx context.Context, rep *report.Report, _ map[string]any) error {
	return export.MySQL(ctx, rep)
}
