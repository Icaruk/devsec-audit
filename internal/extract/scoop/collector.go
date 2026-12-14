//go:build windows

// Package scoop collects packages installed with Scoop (Windows only).
package scoop

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the scoop collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "scoop" }

// Collect runs scoop export and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "scoop", "export")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
