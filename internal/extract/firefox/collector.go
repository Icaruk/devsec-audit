// Package firefox collects browser extensions of the Gecko family (Firefox,
// Thunderbird, LibreWolf, Waterfox, Zen...): every fork keeps the same
// profile layout, the same add-on GUID namespace and the same Mozilla
// blocklist, so one collector covers them all.
package firefox

import (
	"context"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the Gecko-family browser extensions collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "browsers" }

// vendors are the app data dirs that hold Profiles/*/extensions.json,
// relative to the user config dir. Names beyond Mozilla's are per-fork
// docs; a wrong one just finds nothing.
var vendors = []string{
	"Mozilla/Firefox",
	"Mozilla/Thunderbird",
	"librewolf", // LibreWolf: %APPDATA%\librewolf\Profiles
	"waterfox",
	"zen",
	"floorp",
}

// Collect reads every profile's extensions.json. A missing dir means that
// browser is not installed.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return nil, nil
	}
	var pkgs []extract.Package
	for _, v := range vendors {
		profiles := filepath.Join(base, filepath.FromSlash(v), "Profiles")
		entries, err := os.ReadDir(profiles)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(profiles, e.Name(), "extensions.json"))
			if err != nil {
				continue
			}
			pkgs = append(pkgs, Parse(b, filepath.Join(v, "Profiles", e.Name()))...)
		}
	}
	return pkgs, nil
}
