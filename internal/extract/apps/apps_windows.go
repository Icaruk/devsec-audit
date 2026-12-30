//go:build windows

package apps

import (
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"golang.org/x/sys/windows/registry"
)

// uninstallHives are the registry locations "Apps & features" reads: the
// 64-bit machine view, the 32-bit one, and the per-user installs.
var uninstallHives = []struct {
	root registry.Key
	path string
}{
	{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
	{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
}

// collectApps enumerates the Uninstall keys and matches display names
// against the catalog. The registry IS the inventory: it covers every
// drive (this machine keeps OBS on D:\Programas) and carries
// DisplayVersion, so no PE parsing and no walking.
func collectApps() []extract.Package {
	byName := map[string]string{}
	for _, app := range Catalog {
		for _, n := range app.WindowsNames {
			byName[strings.ToLower(n)] = app.Name
		}
	}
	var pkgs []extract.Package
	seen := map[string]bool{}
	for _, hive := range uninstallHives {
		k, err := registry.OpenKey(hive.root, hive.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}
		for _, sub := range names {
			sk, err := registry.OpenKey(hive.root, filepath.Join(hive.path, sub), registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			display, _, _ := sk.GetStringValue("DisplayName")
			version, _, _ := sk.GetStringValue("DisplayVersion")
			sk.Close()
			name := byName[strings.ToLower(strings.TrimSpace(display))]
			if name == "" || version == "" || seen[name] {
				continue
			}
			seen[name] = true
			pkgs = append(pkgs, pkg(name, version, display))
		}
	}
	return pkgs
}
