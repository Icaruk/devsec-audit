// Package npm collects globally installed npm packages.
package npm

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the npm collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "npm" }

// Collect runs npm ls -g --json --depth=0 and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "npm", "ls", "-g", "--json", "--depth=0")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
