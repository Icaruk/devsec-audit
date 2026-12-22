// Package rustup collects the Rust toolchains installed with rustup:
// ~/.rustup/toolchains/<version-triple-target> directories. Moving
// channels (stable, beta, nightly) have no fixed version to audit and
// are skipped. The EOL source judges the cycles (endoflife.date/rust).
package rustup

import (
	"context"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the rustup collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "rustup" }

// Collect lists the toolchain directories under $RUSTUP_HOME (default
// ~/.rustup). A missing rustup yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	return Parse(extract.VersionDirLines(roots()...)), nil
}

func roots() []string {
	if d := os.Getenv("RUSTUP_HOME"); d != "" {
		return []string{filepath.Join(d, "toolchains")}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return []string{filepath.Join(home, ".rustup", "toolchains")}
	}
	return nil
}
