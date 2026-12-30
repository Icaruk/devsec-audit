// Pure parsing of gradle.lockfile: one dependency per line, in the
// documented format "group:artifact:version=configuration1,configuration2"
// with empty lines and comments mixed in.
package gradle

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// ParseLockfile extracts one maven-ecosystem package per lock line. The
// configurations after "=" are lockfile metadata, not identity; lines
// without full coordinates contribute nothing.
func ParseLockfile(b []byte) []extract.Package {
	var pkgs []extract.Package
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if i := strings.IndexByte(l, '='); i > 0 {
			l = l[:i]
		}
		parts := strings.Split(l, ":")
		if len(parts) != 3 {
			continue
		}
		group, name, version := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
		if group == "" || name == "" || version == "" {
			continue
		}
		pkgs = append(pkgs, extract.Package{
			Namespace: group, Name: name, Version: version, Ecosystem: "maven",
		})
	}
	return pkgs
}
