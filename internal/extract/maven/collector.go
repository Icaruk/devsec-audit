// Package maven collects JVM artifacts from the local m2 repository
// (~/.m2/repository): every installed artifact carries a pom.properties
// with its exact coordinates (groupId, artifactId, version). The same
// file ships inside every jar's META-INF/maven, which is where the
// testdata fixture comes from (a real jar from Maven Central). No maven
// binary, no exec: the repository IS the state.
package maven

import (
	"context"
	"os"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the maven collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "maven" }

// Collect finds every pom.properties under the m2 repository and parses
// it. Maven names them <artifact>-<version>.pom.properties, hence the
// suffix walk. A missing repository yields no packages, never a scan
// error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, path := range extract.WalkSuffixFiles(ctx, ".pom.properties") {
		// pom.properties files are also embedded inside jars all over the
		// disk; those describe other software's dependencies, not
		// artifacts installed on this machine.
		sep := string(os.PathSeparator) // windows paths carry \, not /
		if !strings.Contains(path, sep+".m2"+sep) {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found := Parse(b)
		for i := range found {
			found[i].Source = "m2: " + path
		}
		pkgs = append(pkgs, found...)
	}
	return pkgs, nil
}
