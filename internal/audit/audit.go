// Package audit matches an SBOM against known vulnerability databases.
// Each Source is independent and the pipeline runs them in parallel.
package audit

import (
	"context"
	"sort"

	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// Result is what one audit source returns: findings and, optionally,
// cautions (warnings) about what it could not verify.
type Result struct {
	Findings []report.Finding
	Warnings []report.Warning
}

// Source queries one vulnerability database for findings against an SBOM.
type Source interface {
	Name() string
	Audit(ctx context.Context, bom *sbom.SBOM) (Result, error)
}

var registry = map[string]Source{}

// Register adds a source. Call it from a source's init.
func Register(s Source) { registry[s.Name()] = s }

// Get returns a source by name, or nil.
func Get(name string) Source { return registry[name] }

// All returns every registered source name, sorted.
func All() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
