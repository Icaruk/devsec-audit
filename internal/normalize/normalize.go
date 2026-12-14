// Package normalize turns raw collector output into the canonical SBOM:
// it assigns a package URL and deduplicates by it.
package normalize

import (
	"fmt"
	"sort"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// maxSources keeps a purl embedded in dozens of Go binaries readable: the
// component carries the first three places it was found and a "+N more"
// marker as the last entry. Sorted first, so the result is stable.
const maxSources = 3

// Normalize converts raw packages into a canonical, deduplicated SBOM.
func Normalize(pkgs []extract.Package) *sbom.SBOM {
	comps := map[string]*sbom.Component{}
	sources := map[string][]string{}
	for _, p := range pkgs {
		purl := sbom.PURL(p.Ecosystem, p.Namespace, p.Name, p.Version)
		if _, ok := comps[purl]; !ok {
			comps[purl] = &sbom.Component{
				Name:      p.Name,
				Version:   p.Version,
				Ecosystem: p.Ecosystem,
				Namespace: p.Namespace,
				Repo:      p.Repo,
				Installed: p.Installed,
				PURL:      purl,
			}
		} else if p.Installed != nil {
			// Same purl found twice (installed copy + leftover folder): the
			// component is installed if any of its copies is.
			comp := comps[purl]
			if comp.Installed == nil {
				v := *p.Installed
				comp.Installed = &v
			} else {
				v := *comp.Installed || *p.Installed
				comp.Installed = &v
			}
		}
		// One purl, many places: the same Go module sits in several
		// binaries, the same npm package under several managers. Keep
		// them all; the triage UI shows where to act.
		if p.Source != "" && !contains(sources[purl], p.Source) {
			sources[purl] = append(sources[purl], p.Source)
		}
	}
	out := &sbom.SBOM{
		GeneratedAt: time.Now().UTC(),
		Components:  make([]sbom.Component, 0, len(comps)),
	}
	for purl, c := range comps {
		if s := sources[purl]; len(s) > 0 {
			c.Sources = limitSources(s)
		}
		out.Components = append(out.Components, *c)
	}
	sort.Slice(out.Components, func(i, j int) bool {
		return out.Components[i].PURL < out.Components[j].PURL
	})
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func limitSources(all []string) []string {
	sort.Strings(all)
	if len(all) <= maxSources {
		return all
	}
	out := make([]string, 0, maxSources+1)
	out = append(out, all[:maxSources]...)
	return append(out, fmt.Sprintf("+%d more", len(all)-maxSources))
}
