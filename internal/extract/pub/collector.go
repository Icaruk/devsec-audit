// Package pub collects Dart/Flutter project dependencies from
// pubspec.lock files. Emitted on the "pub" ecosystem: OSV indexes Pub and
// the purl type exists, so queries answer with zero new audit code.
package pub

import (
	"context"
	"os"
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the pub collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "pub" }

// Collect finds every pubspec.lock under the home and parses it. An
// unreadable lockfile yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, path := range extract.WalkLockfiles(ctx, "pubspec.lock") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, p := range Parse(b) {
			p.Source = "pubspec.lock: " + path
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

var (
	nameLine    = regexp.MustCompile(`^  ([^ #][^:]*):$`)
	versionLine = regexp.MustCompile(`^    version: "?([^"\s]+)"?$`)
	sourceLine  = regexp.MustCompile(`^    source: (.+)$`)
)

// Parse reads the packages: map of a pubspec.lock: two-space-indented
// package names, each with four-space version and source lines. The SDK
// packages (flutter, dart) report placeholder versions: they are the
// runtimes, not auditable dependencies, and are skipped.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	name, version, source := "", "", ""
	flush := func() {
		if name != "" && version != "" && source != "sdk" {
			pkgs = append(pkgs, extract.Package{Name: name, Version: version, Ecosystem: "pub"})
		}
		name, version, source = "", "", ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if m := nameLine.FindStringSubmatch(l); m != nil {
			flush()
			name = strings.TrimSpace(m[1])
			continue
		}
		if name == "" {
			continue
		}
		if m := versionLine.FindStringSubmatch(l); m != nil {
			version = m[1]
		} else if m := sourceLine.FindStringSubmatch(l); m != nil {
			source = strings.TrimSpace(m[1])
		}
	}
	flush()
	return pkgs
}
