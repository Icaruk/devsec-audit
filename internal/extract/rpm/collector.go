// Package rpm collects RPM-based distro packages via rpm -qa. The purl
// namespace is the OSV ecosystem slug, verified live against the API:
// rocky-linux (Rocky Linux), almalinux (AlmaLinux), redhat (Red Hat),
// suse (SUSE), opensuse (openSUSE). Distros OSV does not index (fedora,
// arch...) yield no packages: un-auditable inventory is not collected.
package rpm

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/osdistro"
)

// New returns the rpm collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "rpm" }

// osvNamespace maps /etc/os-release ids to the purl namespace OSV answers
// to. Empty means the distro has no feed: collect nothing.
var osvNamespace = map[string]string{
	"rocky":      "rocky-linux",
	"almalinux":  "almalinux",
	"rhel":       "redhat",
	"redhat":     "redhat",
	"suse":       "suse",
	"sles":       "suse",
	"sles_sap":   "suse",
	"opensuse":   "opensuse",
	"opensuse-leap": "opensuse",
}

// Collect runs rpm -qa with a tab-separated queryformat and tags every
// package with the distro namespace. A missing rpm or an unindexable
// distro yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "rpm", "-qa", "--queryformat", "${NAME}\t${EVR}\n")
	if !ok {
		return nil, nil
	}
	pkgs := Parse(out)
	id, ok := osdistro.ID()
	if !ok {
		return nil, nil
	}
	ns, ok := osvNamespace[id]
	if !ok {
		return nil, nil // no OSV feed for this distro
	}
	for i := range pkgs {
		pkgs[i].Namespace = ns
		pkgs[i].Source = "rpm"
	}
	return pkgs, nil
}
