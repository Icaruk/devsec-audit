package dpkg

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads `dpkg-query -W -f="${Package}\t${Version}\n"`: one
// "name<TAB>version" per line.
func Parse(out []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(out), "\n") {
		name, version, found := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		if found && name != "" {
			pkgs = append(pkgs, extract.Package{Name: name, Version: version, Ecosystem: "dpkg", Source: "dpkg"})
		}
	}
	return pkgs
}
