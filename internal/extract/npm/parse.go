package npm

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Dep is one entry of an npm-style "dependencies" map.
type Dep struct {
	Version string `json:"version"`
}

// Parse reads `npm ls -g --json --depth=0`.
func Parse(out []byte) []extract.Package {
	var tree struct {
		Dependencies map[string]Dep `json:"dependencies"`
	}
	if json.Unmarshal(out, &tree) != nil {
		return nil
	}
	return FromDependencies(tree.Dependencies, "npm", "npm-global")
}

// FromDependencies turns an npm-style "dependencies" map into packages. It
// is shared with the other npm-family managers (pnpm).
func FromDependencies(deps map[string]Dep, eco, source string) []extract.Package {
	pkgs := make([]extract.Package, 0, len(deps))
	for name, dep := range deps {
		pkgs = append(pkgs, extract.Package{Name: name, Version: dep.Version, Ecosystem: eco, Source: source})
	}
	return pkgs
}
