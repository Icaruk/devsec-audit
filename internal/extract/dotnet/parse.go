package dotnet

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// line matches "<PackageId> <Version> <Commands...>". Headers are skipped by
// prefix and rules (lines of dashes) never match after trimming.
var line = regexp.MustCompile(`^(\S+)\s+(\d\S*)\s`)

// Parse reads `dotnet tool list [-g]`. Local listings add a Manifest column
// on newer SDKs; the first two columns are the same either way.
func Parse(out []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "-") || strings.HasPrefix(l, "Package") {
			continue
		}
		if m := line.FindStringSubmatch(l); m != nil {
			pkgs = append(pkgs, extract.Package{Name: m[1], Version: m[2], Ecosystem: "dotnet", Source: "dotnet-tool"})
		}
	}
	return pkgs
}
