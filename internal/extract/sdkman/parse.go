// Pure parsing of "candidate/version" lines: java/17.0.9-tem,
// gradle/8.5, maven/3.9.6.
package sdkman

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns candidate/version lines into runtime packages. The version
// keeps its distro suffix ("-tem"): EOL cycle matching only needs the
// major prefix ("17" for eclipse-temurin), and normalize keeps the full
// identity.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(b), "\n") {
		name, ver, ok := strings.Cut(strings.TrimSpace(l), "/")
		if !ok || name == "" || ver == "" {
			continue
		}
		if ver[0] < '0' || ver[0] > '9' {
			continue // "current" symlink-style names are not versions
		}
		pkgs = append(pkgs, extract.Package{Name: name, Version: ver, Ecosystem: "sdkman"})
	}
	return pkgs
}
