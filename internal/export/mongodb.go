// Package export ships the report to external sinks. Each sink is its
// own file and its own function; a pipeline stage is one export target.
package export

import (
	"context"
	"fmt"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// MongoDB persists the report to MongoDB. Stub.
func MongoDB(ctx context.Context, rep *report.Report) error {
	// TODO: connect, then upsert or insert each finding by ID.
	_ = ctx
	_ = rep
	return fmt.Errorf("export_mongodb: not implemented yet")
}
