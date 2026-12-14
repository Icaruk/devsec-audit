package mise

import (
	"encoding/json"
	"sort"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse reads `mise ls --json`: an object keyed by tool ("node", or
// "backend:name" for non-default backends), each with its installed versions.
// Order is sorted so the output is stable.
func Parse(out []byte) []extract.Package {
	var tools map[string][]struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(out, &tools) != nil {
		return nil
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	var pkgs []extract.Package
	for _, name := range names {
		for _, i := range tools[name] {
			pkgs = append(pkgs, extract.Package{Name: name, Version: i.Version, Ecosystem: "mise", Source: "mise"})
		}
	}
	return pkgs
}
