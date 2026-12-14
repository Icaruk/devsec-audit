package cargo

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// line matches both forms of `cargo install --list`:
//
//	name v1.2.3:
//	name v0.1.0 (/path/to/crate):
var line = regexp.MustCompile(`^(\S+)\s+v(\S+?)(?:\s+\([^)]*\))?:$`)

// Parse reads `cargo install --list`. The indented binary names under each
// crate are skipped.
func Parse(out []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(out), "\n") {
		if m := line.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			pkgs = append(pkgs, extract.Package{Name: m[1], Version: m[2], Ecosystem: "cargo", Source: "cargo-install"})
		}
	}
	return pkgs
}
