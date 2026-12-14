// Package github will match components against the GitHub Advisory
// Database (GHSA) through the GitHub REST API.
package github

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// New returns the GitHub Advisory source.
func New() audit.Source { return Source{} }

// Source is a stub: it returns no findings until implemented.
type Source struct{}

func (Source) Name() string { return "github" }

func (Source) Audit(context.Context, *sbom.SBOM) (audit.Result, error) {
	// TODO: GET /advisories per ecosystem, name and version. Needs a token
	// for sane rate limits.
	return audit.Result{}, nil
}
