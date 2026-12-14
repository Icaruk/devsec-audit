// Package dpkg collects Debian/Ubuntu system packages.
package dpkg

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/osdistro"
)

// New returns the dpkg collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "dpkg" }

// Collect runs dpkg-query and tags every package with the distro, which OSV
// needs in the purl namespace (pkg:deb/ubuntu/tar).
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n")
	if !ok {
		return nil, nil
	}
	pkgs := Parse(out)
	if id, ok := osdistro.ID(); ok {
		for i := range pkgs {
			pkgs[i].Namespace = id
		}
	}
	return pkgs, nil
}
