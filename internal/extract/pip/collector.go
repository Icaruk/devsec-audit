// Package pip collects globally installed Python packages.
package pip

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the pip collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "pip" }

// Collect runs pip3 list --format=json and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "pip3", "list", "--format=json", "--disable-pip-version-check")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
