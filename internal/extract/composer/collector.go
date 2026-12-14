// Package composer collects Composer global packages.
package composer

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the composer collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "composer" }

// Collect runs composer global show --format=json and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "composer", "global", "show", "--format=json", "--no-interaction", "--no-ansi")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
