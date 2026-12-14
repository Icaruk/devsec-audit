// Package uv collects tools installed with uv.
package uv

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the uv collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "uv" }

// Collect runs uv tool list and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "uv", "tool", "list")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
