package firefox

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads a profile's extensions.json, the XPIDatabase snapshot. Field
// names per XPIDatabase.sys.mjs. Only visible extensions of user-reachable
// locations count: system and built-in add-ons ship signed with the
// browser itself.
func Parse(b []byte, dir string) []extract.Package {
	var db struct {
		Addons []struct {
			ID       string `json:"id"`
			Version  string `json:"version"`
			Type     string `json:"type"`
			Visible  bool   `json:"visible"`
			Location string `json:"location"`
		} `json:"addons"`
	}
	if json.Unmarshal(b, &db) != nil {
		return nil
	}
	var pkgs []extract.Package
	for _, a := range db.Addons {
		if a.Type != "extension" || !a.Visible || a.ID == "" || a.Version == "" {
			continue
		}
		switch a.Location {
		case "app-system-defaults", "app-builtin":
			continue
		}
		pkgs = append(pkgs, extract.Package{Name: a.ID, Version: a.Version, Ecosystem: "browsers", Source: dir})
	}
	return pkgs
}
