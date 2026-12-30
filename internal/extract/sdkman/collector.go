// Package sdkman collects the toolchains installed with sdkman:
// ~/.sdkman/candidates/<tool>/<version> (java, gradle, maven, kotlin...).
// The EOL source judges the runtime cycles (endoflife.date: java maps to
// eclipse-temurin, maven to apache-maven).
package sdkman

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the sdkman collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "sdkman" }

// Collect lists the version directories under every candidate. A missing
// sdkman yields no packages, never a scan error. The name is the
// candidate: "java", "gradle" — exactly the names the EOL products map
// keys on.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	base := os.Getenv("SDKMAN_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil
		}
		base = filepath.Join(home, ".sdkman")
	}
	candidates, err := os.ReadDir(filepath.Join(base, "candidates"))
	if err != nil {
		return nil, nil
	}
	var lines []string
	for _, c := range candidates {
		if !c.IsDir() {
			continue
		}
		versions, err := os.ReadDir(filepath.Join(base, "candidates", c.Name()))
		if err != nil {
			continue
		}
		for _, v := range versions {
			if v.IsDir() {
				lines = append(lines, c.Name()+"/"+v.Name())
			}
		}
	}
	return Parse([]byte(strings.Join(lines, "\n"))), nil
}
