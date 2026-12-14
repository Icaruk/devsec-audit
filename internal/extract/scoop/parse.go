package scoop

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads `scoop export` (JSON): the apps installed through Scoop.
func Parse(out []byte) []extract.Package {
	var x struct {
		Apps []struct {
			Name    string `json:"Name"`
			Version string `json:"Version"`
		} `json:"apps"`
	}
	if json.Unmarshal(out, &x) != nil {
		return nil
	}
	pkgs := make([]extract.Package, 0, len(x.Apps))
	for _, a := range x.Apps {
		pkgs = append(pkgs, extract.Package{Name: a.Name, Version: a.Version, Ecosystem: "scoop", Source: "scoop"})
	}
	return pkgs
}
