// Package nvm collects the Node.js runtimes installed with nvm (nvm-sh on
// unix, nvm-windows on Windows). Every installed version is reported: any
// of them can be selected per shell, so all of them are on the attack
// surface. The active version is not resolved (the alias/default file
// holds a major, not a full version): Installed stays nil.
package nvm

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the nvm collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "nvm" }

// Collect lists the version directories under every nvm root. No exec:
// nvm is a shell function, its state is the directory tree.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	return Parse(extract.VersionDirLines(roots()...)), nil
}

// roots covers nvm-sh ($NVM_DIR, default ~/.nvm, versions under
// versions/node) and nvm-windows (versions directly under its root,
// default %APPDATA%\nvm).
func roots() []string {
	var roots []string
	if d := os.Getenv("NVM_DIR"); d != "" {
		roots = append(roots, filepath.Join(d, "versions", "node"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, ".nvm", "versions", "node"))
	}
	if runtime.GOOS == "windows" {
		if cfg, err := os.UserConfigDir(); err == nil {
			roots = append(roots, filepath.Join(cfg, "nvm"))
		}
	}
	return roots
}
