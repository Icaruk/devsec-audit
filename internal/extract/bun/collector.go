// Package bun collects bun's global packages by reading its global
// node_modules dir: `bun pm ls -g` has no stable machine-readable output.
package bun

import (
	"context"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the bun collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "bun" }

// Collect lists $BUN_INSTALL/install/global/node_modules (default ~/.bun).
func (collector) Collect(context.Context) ([]extract.Package, error) {
	root := os.Getenv("BUN_INSTALL")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil
		}
		root = filepath.Join(home, ".bun")
	}
	return ParseDir(filepath.Join(root, "install", "global", "node_modules")), nil
}
