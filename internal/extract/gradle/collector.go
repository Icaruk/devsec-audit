// Package gradle collects JVM artifacts from gradle: the module cache
// (~/.gradle/caches/modules-2/files-2.1/<group-path>/<artifact>/<version>)
// and project gradle.lockfiles ("group:artifact:version=classifiers").
// Both emit the MAVEN ecosystem on purpose: a JVM artifact's purl is
// pkg:maven/group/artifact@version — that is what OSV answers to — while
// the repo's purlType("gradle") would produce un-queryable pkg:gradle
// purls. Normalization then dedups gradle-cached and m2-installed
// coordinates into one component.
package gradle

import (
	"context"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the gradle collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "gradle" }

// Collect reads the module cache and every gradle.lockfile under the
// home. A missing cache or unreadable lockfile yields no packages, never
// a scan error. No exec: gradle's state IS the tree and the lockfiles.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package

	home, err := os.UserHomeDir()
	if err == nil {
		cache := filepath.Join(home, ".gradle", "caches", "modules-2", "files-2.1")
		for _, p := range parseCache(cache) {
			p.Source = "gradle cache"
			pkgs = append(pkgs, p)
		}
	}
	for _, path := range extract.WalkLockfiles(ctx, "gradle.lockfile") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, p := range ParseLockfile(b) {
			p.Source = "gradle.lockfile: " + path
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

// parseCache reads the module cache coordinates: three flat levels,
// files-2.1/<group-with-dots>/<artifact>/<version> — the group is one
// dotted directory name, unlike m2's nested slashes. The hash and file
// levels below the version are irrelevant to identity.
func parseCache(root string) []extract.Package {
	var out []extract.Package
	groups, err := os.ReadDir(root)
	if err != nil {
		return nil // no gradle cache: nothing, never an error
	}
	for _, g := range groups {
		if !g.IsDir() || isVersionish(g.Name()) {
			continue
		}
		artifacts, err := os.ReadDir(filepath.Join(root, g.Name()))
		if err != nil {
			continue
		}
		for _, a := range artifacts {
			if !a.IsDir() {
				continue
			}
			versions, err := os.ReadDir(filepath.Join(root, g.Name(), a.Name()))
			if err != nil {
				continue
			}
			for _, v := range versions {
				if v.IsDir() && isVersionish(v.Name()) {
					out = append(out, extract.Package{
						Namespace: g.Name(), Name: a.Name(), Version: v.Name(),
						Ecosystem: "maven",
					})
				}
			}
		}
	}
	return out
}

// isVersionish reports whether a directory name looks like a version:
// starts with a digit (2.0.9, 1.1.0-jre). Group and artifact segments
// never do.
func isVersionish(name string) bool {
	return name != "" && name[0] >= '0' && name[0] <= '9'
}
