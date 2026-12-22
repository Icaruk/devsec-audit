package asdf

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns "plugin/version" lines into packages. Non-numeric versions
// (asdf accepts lts-* style tags) are skipped: they cannot be matched
// against a feed.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(b), "\n") {
		parts := strings.Split(strings.TrimSpace(l), "/")
		if len(parts) != 2 {
			continue
		}
		name, ver := parts[0], strings.TrimPrefix(parts[1], "v")
		if ver == "" || ver[0] < '0' || ver[0] > '9' || !strings.Contains(ver, ".") {
			continue
		}
		pkgs = append(pkgs, extract.Package{Name: name, Version: ver, Ecosystem: "asdf"})
	}
	return pkgs
}
