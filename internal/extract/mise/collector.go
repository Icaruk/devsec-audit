// Package mise collects toolchains installed with mise.
package mise

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the mise collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "mise" }

// Collect runs mise ls --json and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "mise", "ls", "--json")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}
