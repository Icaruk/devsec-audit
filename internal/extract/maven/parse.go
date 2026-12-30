// Pure parsing of pom.properties: java properties format, three keys
// (groupId, artifactId, version), comments with #. The group is the purl
// NAMESPACE: pkg:maven/<group>/<artifact>@<version>, which is exactly
// what OSV's Maven ecosystem answers to.
package maven

import (
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse extracts one package from a pom.properties document. Anything
// missing a coordinate contributes nothing: a partial identity cannot be
// matched against a feed.
func Parse(b []byte) []extract.Package {
	var group, artifact, version string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "!") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			group = strings.TrimSpace(v)
		case "artifactId":
			artifact = strings.TrimSpace(v)
		case "version":
			version = strings.TrimSpace(v)
		}
	}
	if group == "" || artifact == "" || version == "" {
		return nil
	}
	return []extract.Package{{
		Name: artifact, Version: version, Namespace: group, Ecosystem: "maven",
	}}
}
