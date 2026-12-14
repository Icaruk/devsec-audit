// Package nvd will match components against the NVD database by CPE.
package nvd

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// New returns the NVD source.
func New() audit.Source { return Source{} }

// Source is a stub: it returns no findings until implemented.
type Source struct{}

func (Source) Name() string { return "nvd" }

func (Source) Audit(context.Context, *sbom.SBOM) (audit.Result, error) {
	// TODO: map purl -> CPE 2.3 and query the NVD API 2.0.
	return audit.Result{}, nil
}
