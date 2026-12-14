package pip

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads `pip3 list --format=json`.
func Parse(out []byte) []extract.Package {
	var list []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(out, &list) != nil {
		return nil
	}
	pkgs := make([]extract.Package, 0, len(list))
	for _, p := range list {
		pkgs = append(pkgs, extract.Package{Name: p.Name, Version: p.Version, Ecosystem: "pip", Source: "pip-global"})
	}
	return pkgs
}
