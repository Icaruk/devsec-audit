// Package pnpm collects pnpm global packages.
package pnpm

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the pnpm collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "pnpm" }

// Collect runs pnpm ls -g --depth 0 --json and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "pnpm", "ls", "-g", "--depth", "0", "--json")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
