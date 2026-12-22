// Package jetbrains collects IDE plugins from every JetBrains product's
// user dir (IntelliJ, Android Studio, WebStorm...). A plugin is a
// directory of jars; the descriptor META-INF/plugin.xml inside one of
// them carries the exact id and version. No IDE and no exec: reading the
// jars IS the inventory.
package jetbrains

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the jetbrains collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "jetbrains" }

// Collect walks every product's plugins directory. A missing JetBrains
// dir (no JetBrains IDEs) yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, product := range productDirs() {
		plugins := filepath.Join(product, "plugins")
		entries, err := os.ReadDir(plugins)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p, ok := readPlugin(filepath.Join(plugins, e.Name()))
			if !ok {
				continue
			}
			p.Source = "jetbrains: " + filepath.Base(product)
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

// productDirs lists every JetBrains product dir under the OS's app-data
// location (IntelliJIdea2024.3, AndroidStudio2024.2, ...).
func productDirs() []string {
	var base string
	home, homeErr := os.UserHomeDir()
	if homeErr != nil {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support", "JetBrains")
	case "windows":
		if cfg, err := os.UserConfigDir(); err == nil { // %APPDATA%
			base = filepath.Join(cfg, "JetBrains")
		}
	default:
		base = filepath.Join(home, ".local", "share", "JetBrains")
	}
	if base == "" {
		return nil
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && strings.Contains(e.Name(), "20") { // products carry a year: IntellijIdea2024.3
			dirs = append(dirs, filepath.Join(base, e.Name()))
		}
	}
	return dirs
}

// readPlugin extracts id and version from a plugin directory: the jar in
// lib/ that carries META-INF/plugin.xml is the plugin's descriptor.
func readPlugin(dir string) (extract.Package, bool) {
	jars, err := filepath.Glob(filepath.Join(dir, "lib", "*.jar"))
	if err != nil {
		return extract.Package{}, false
	}
	// Smallest jar first: the descriptor jar is the plugin's own, not a
	// bundled library.
	sortBySize(jars)
	for _, jar := range jars {
		b, ok := readPluginXML(jar)
		if !ok {
			continue
		}
		if p, ok := ParsePluginXML(b); ok {
			p.Ecosystem = "jetbrains"
			return p, true
		}
	}
	return extract.Package{}, false
}

// sortBySize orders jar paths by file size, smallest first.
func sortBySize(paths []string) {
	stats := make([]int64, len(paths))
	for i, p := range paths {
		if st, err := os.Stat(p); err == nil {
			stats[i] = st.Size()
		}
	}
	for i := 1; i < len(paths); i++ {
		for j := i; j > 0 && stats[j] < stats[j-1]; j-- {
			paths[j], paths[j-1] = paths[j-1], paths[j]
			stats[j], stats[j-1] = stats[j-1], stats[j]
		}
	}
}

// readPluginXML extracts META-INF/plugin.xml from a jar.
func readPluginXML(jar string) ([]byte, bool) {
	zr, err := zip.OpenReader(jar)
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != "META-INF/plugin.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, false
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		return b, err == nil
	}
	return nil, false
}
