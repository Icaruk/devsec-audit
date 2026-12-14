package composer

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads `composer global show --format=json`. Composer 2 wraps the
// list in {"installed": [...]}; a bare array is accepted too.
func Parse(out []byte) []extract.Package {
	var body struct {
		Installed []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"installed"`
	}
	if json.Unmarshal(out, &body) != nil || len(body.Installed) == 0 {
		return parseArray(out)
	}
	pkgs := make([]extract.Package, 0, len(body.Installed))
	for _, p := range body.Installed {
		pkgs = append(pkgs, extract.Package{Name: p.Name, Version: p.Version, Ecosystem: "composer", Source: "composer-global"})
	}
	return pkgs
}

func parseArray(out []byte) []extract.Package {
	var list []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(out, &list) != nil {
		return nil
	}
	pkgs := make([]extract.Package, 0, len(list))
	for _, p := range list {
		pkgs = append(pkgs, extract.Package{Name: p.Name, Version: p.Version, Ecosystem: "composer", Source: "composer-global"})
	}
	return pkgs
}
