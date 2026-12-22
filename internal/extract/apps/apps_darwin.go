//go:build darwin

package apps

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// collectApps reads every bundle's Info.plist under /Applications and
// ~/Applications and matches it against the catalog's bundle ids.
func collectApps() []extract.Package {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	byID := map[string]string{}
	for _, app := range Catalog {
		for _, id := range app.BundleIDs {
			byID[id] = app.Name
		}
	}
	var pkgs []extract.Package
	for _, root := range []string{"/Applications", filepath.Join(home, "Applications")} {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, e.Name(), "Contents", "Info.plist"))
			if err != nil {
				continue
			}
			bundleID, version := ParsePlist(b)
			name := byID[bundleID]
			if name == "" || version == "" {
				continue
			}
			pkgs = append(pkgs, pkg(name, version, filepath.Join(root, e.Name())))
		}
	}
	return pkgs
}
