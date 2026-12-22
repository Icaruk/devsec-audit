// Pure parsing of the apk installed database: one block per package,
// KEY:value lines (P: name, V: version, o: origin, ...), blocks separated
// by blank lines. The documented apk-tools format, stable for years.
package apk

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse extracts name and version per package block. Every other key is
// ignored; blocks without both coordinates contribute nothing.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	name, version := "", ""
	flush := func() {
		if name != "" && version != "" {
			pkgs = append(pkgs, extract.Package{Name: name, Version: version, Ecosystem: "apk"})
		}
		name, version = "", ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch k {
		case "P":
			name = v
		case "V":
			version = v
		}
	}
	flush()
	return pkgs
}
