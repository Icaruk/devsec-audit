// Package gem collects installed Ruby gems.
package gem

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the gem collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "gem" }

// Collect runs gem list --local and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "gem", "list", "--local")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
