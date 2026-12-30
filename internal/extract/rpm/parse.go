// Pure parsing of the queryformat output we control: NAME\tEVR per line.
// EVR keeps the release suffix (1.34.0-9.el9): OSV's RPM ranges compare
// full EVRs.
package rpm

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns NAME\tEVR lines into packages.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(b), "\n") {
		name, ver, ok := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		if !ok || name == "" || ver == "" {
			continue
		}
		pkgs = append(pkgs, extract.Package{Name: name, Version: ver, Ecosystem: "rpm"})
	}
	return pkgs
}
