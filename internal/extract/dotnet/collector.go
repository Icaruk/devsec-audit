// Package dotnet collects .NET global tools.
package dotnet

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the dotnet collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "dotnet" }

// Collect runs dotnet tool list -g and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "dotnet", "tool", "list", "-g")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
