package gem

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// line matches "name (1.2.3)" and "name (1.2.3, default: 4.5.6)". Bundled
// gems print "name (default: 4.5.6)": the version is what follows the colon.
var line = regexp.MustCompile(`^(\S+) \(([^)]+)\)`)

// Parse reads `gem list --local`, preferring an installed version over the
// bundled ("default:") one.
func Parse(out []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(out), "\n") {
		m := line.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		version := ""
		for _, v := range strings.Split(m[2], ",") {
			if v = strings.TrimSpace(v); v != "" && !strings.HasPrefix(v, "default:") {
				version = v
				break
			}
		}
		if version == "" {
			version = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.Split(m[2], ",")[0]), "default:"))
		}
		if version != "" {
			pkgs = append(pkgs, extract.Package{Name: m[1], Version: version, Ecosystem: "gem", Source: "gem"})
		}
	}
	return pkgs
}
