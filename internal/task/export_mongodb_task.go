package task

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/export"
	"github.com/devsec-audit/devsec-audit/internal/report"
)

// export_mongodb persists the report to MongoDB.
func init() { Register("export_mongodb", exportMongoDBTask{}) }

type exportMongoDBTask struct{}

// Run persists the report to MongoDB (stub).
func (exportMongoDBTask) Run(ctx context.Context, rep *report.Report, _ map[string]any) error {
	return export.MongoDB(ctx, rep)
}
