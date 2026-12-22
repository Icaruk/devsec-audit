// Package yarn collects project dependencies from yarn.lock files: both
// classic (v1) and Berry share the same text format — quoted spec headers
// ("pkg@range", one per alias) followed by indented "version" lines. There
// is no yarn global surface worth auditing (berry removed globals), so the
// lockfiles ARE the inventory. Every lockfile under the home is found via
// extract.WalkLockfiles, and the emitted packages carry the real npm
// ecosystem: purl pkg:npm/..., OSV audits them with zero new code, and
// normalize dedups them against npm/pnpm/bun globals and lockfiles.
package yarn

import (
	"context"
	"os"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the yarn collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "yarn" }

// Collect finds every yarn.lock under the home and parses it. An
// unreadable lockfile yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, path := range extract.WalkLockfiles(ctx, "yarn.lock") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, p := range Parse(b) {
			p.Source = "yarn.lock: " + path
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}
