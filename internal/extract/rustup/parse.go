// Pure parsing of rustup toolchain directory names:
// "1.75.0-x86_64-apple-darwin" is a versioned toolchain, "stable-x86_64"
// a moving channel. The version is the segment before the first "-".
package rustup

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns toolchain directory names into rust runtime packages.
// Channel names (stable, beta, nightly) and non-numeric versions are
// skipped: a moving target cannot be matched against a feed.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		ver, _, _ := strings.Cut(l, "-")
		if ver == "" || ver[0] < '0' || ver[0] > '9' || !strings.Contains(ver, ".") {
			continue
		}
		pkgs = append(pkgs, extract.Package{Name: "rust", Version: ver, Ecosystem: "rustup"})
	}
	return pkgs
}
