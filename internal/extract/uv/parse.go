package uv

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// line matches "name vX.Y.Z". The indented "- binary" lines under each tool
// are skipped: they are what the tool exposes, not packages.
var line = regexp.MustCompile(`^([^-]\S*)\s+(\S+)$`)

// Parse reads `uv tool list`.
func Parse(out []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "-") {
			continue
		}
		if m := line.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			pkgs = append(pkgs, extract.Package{Name: m[1], Version: strings.TrimPrefix(m[2], "v"), Ecosystem: "uv", Source: "uv-tool"})
		}
	}
	return pkgs
}
