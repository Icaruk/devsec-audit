package pnpm

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/npm"
)

// Parse reads `pnpm ls -g --depth 0 --json`: an array of global dirs, each
// with an npm-style "dependencies" map.
func Parse(out []byte) []extract.Package {
	var dirs []struct {
		Dependencies map[string]npm.Dep `json:"dependencies"`
	}
	if json.Unmarshal(out, &dirs) != nil {
		return nil
	}
	var pkgs []extract.Package
	for _, d := range dirs {
		pkgs = append(pkgs, npm.FromDependencies(d.Dependencies, "pnpm", "pnpm-global")...)
	}
	return pkgs
}
