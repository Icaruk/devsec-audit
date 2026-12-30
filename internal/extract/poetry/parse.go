// Pure parsing of poetry.lock: a [[package]] table per dependency, with
// name = "x" and version = "y" lines. Only those three shapes are read;
// everything else in the file (metadata, dependencies, hashes) is
// identity-irrelevant.
package poetry

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

var (
	pkgHeader = regexp.MustCompile(`^\[\[package\]\]`)
	nameLine  = regexp.MustCompile(`^name\s*=\s*"([^"]+)"`)
	verLine   = regexp.MustCompile(`^version\s*=\s*"([^"]+)"`)
)

// Parse extracts one package per [[package]] block. Blocks missing either
// coordinate contribute nothing.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	name, version := "", ""
	flush := func() {
		if name != "" && version != "" {
			pkgs = append(pkgs, extract.Package{Name: name, Version: version, Ecosystem: "poetry"})
		}
		name, version = "", ""
	}
	inPackage := false
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if pkgHeader.MatchString(l) {
			flush()
			inPackage = true
			continue
		}
		if strings.HasPrefix(l, "[") { // [metadata], [package.extras], ...
			if !strings.HasPrefix(l, "[[") {
				inPackage = false
			}
			continue
		}
		if !inPackage {
			continue
		}
		if m := nameLine.FindStringSubmatch(l); m != nil {
			name = m[1]
		} else if m := verLine.FindStringSubmatch(l); m != nil {
			version = m[1]
		}
	}
	flush()
	return pkgs
}
