// Package swift collects Swift Package Manager dependencies from
// Package.resolved lockfiles (v1 and v2/v3 shapes). Emitted on the
// "swift" ecosystem: OSV indexes Swift packages as SwiftURL, and its purl
// translation answers pkg:swift/<host>/<owner>/<repo>@<version> directly
// (verified live: swift-nio 2.62.0 matches three advisories, 2.100.0 none).
package swift

import (
	"context"
	"os"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the swift collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "swift" }

// Collect finds every Package.resolved under the home and parses it. An
// unreadable lockfile yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, path := range extract.WalkLockfiles(ctx, "Package.resolved") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, p := range Parse(b) {
			p.Source = "Package.resolved: " + path
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}
