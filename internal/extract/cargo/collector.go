// Package cargo collects crates installed with cargo install.
package cargo

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the cargo collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "cargo" }

// Collect runs cargo install --list and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "cargo", "install", "--list")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
