// Package fnm collects the Node.js runtimes managed by fnm. Version
// directories live under node-versions/v<version> (each with an
// installation/ subdir); FNM_DIR relocates the root, whose default is the
// OS data home (~/.local/share/fnm on linux, ~/Library/Application
// Support/fnm on macOS, %APPDATA%\fnm on Windows) plus ~/.fnm for the
// curl-script install.
package fnm

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the fnm collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "fnm" }

// Collect lists the version directories. No exec: fnm's state is the tree.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	return Parse(extract.VersionDirLines(roots()...)), nil
}

// roots returns every candidate FNM_DIR root, each with node-versions.
// Overlapping roots are harmless: normalize dedups by purl.
func roots() []string {
	var roots []string
	add := func(p string) { roots = append(roots, filepath.Join(p, "node-versions")) }
	if d := os.Getenv("FNM_DIR"); d != "" {
		add(d)
	}
	home, homeErr := os.UserHomeDir()
	if homeErr == nil {
		add(filepath.Join(home, ".fnm")) // curl-script install sets FNM_DIR here
	}
	switch runtime.GOOS {
	case "darwin":
		if homeErr == nil {
			add(filepath.Join(home, "Library", "Application Support", "fnm"))
		}
	case "windows":
		if cfg, err := os.UserConfigDir(); err == nil { // %APPDATA%\fnm: fnm's dirs default
			add(filepath.Join(cfg, "fnm"))
		}
		if cache, err := os.UserCacheDir(); err == nil { // %LOCALAPPDATA%\fnm
			add(filepath.Join(cache, "fnm"))
		}
	default:
		if homeErr == nil {
			add(filepath.Join(home, ".local", "share", "fnm"))
		}
	}
	return roots
}
