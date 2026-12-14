package vscode

import (
	"encoding/json"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// ParseManifest reads an extension's package.json. The package name is
// "publisher.name", which is how extensions are identified; the manifest's
// `repository` (string or {type, url}) is kept: advisories filed against
// the source repository are matched by its git tag commits.
func ParseManifest(b []byte, dir string) (extract.Package, bool) {
	var m struct {
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		Publisher  string          `json:"publisher"`
		Repository json.RawMessage `json:"repository"`
	}
	if json.Unmarshal(b, &m) != nil || m.Name == "" || m.Version == "" {
		return extract.Package{}, false
	}
	name := m.Name
	if m.Publisher != "" {
		name = m.Publisher + "." + m.Name
	}
	return extract.Package{Name: name, Version: m.Version, Ecosystem: "vscode", Source: dir, Repo: repoURL(m.Repository)}, true
}

// repoURL narrows the manifest's `repository` field, which is either a
// plain string or a {type, url} object.
func repoURL(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.URL
	}
	return ""
}
