// Package volta collects the Node.js runtimes managed by volta. Images
// live under tools/image/node/<version> — no "v" prefix in the directory
// name (verified against real installs). VOLTA_HOME relocates the tree.
package volta

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the volta collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "volta" }

// Collect lists the image directories. No exec: volta's state is the tree.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	return Parse(extract.VersionDirLines(roots()...)), nil
}

// roots: $VOLTA_HOME, default ~/.volta on unix and %LOCALAPPDATA%\Volta
// on Windows (volta's documented fixed location).
func roots() []string {
	var roots []string
	if d := os.Getenv("VOLTA_HOME"); d != "" {
		roots = append(roots, filepath.Join(d, "tools", "image", "node"))
	}
	if runtime.GOOS == "windows" {
		if cache, err := os.UserCacheDir(); err == nil { // %LOCALAPPDATA%
			roots = append(roots, filepath.Join(cache, "Volta", "tools", "image", "node"))
		}
		return roots
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, ".volta", "tools", "image", "node"))
	}
	return roots
}
