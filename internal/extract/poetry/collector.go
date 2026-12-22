// Package poetry collects project dependencies from poetry.lock files
// (TOML: [[package]] blocks with name and version). Emitted on the
// poetry ecosystem, which maps to the pypi purl: OSV answers, and
// normalize dedups the same package against pip/uv installs and any other
// pypi-typed ecosystem.
package poetry

import (
	"context"
	"os"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the poetry collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "poetry" }

// Collect finds every poetry.lock under the home and parses it. An
// unreadable lockfile yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, path := range extract.WalkLockfiles(ctx, "poetry.lock") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, p := range Parse(b) {
			p.Source = "poetry.lock: " + path
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}
