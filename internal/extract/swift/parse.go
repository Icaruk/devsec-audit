// Pure parsing of Package.resolved. Two shapes exist:
//   - v2/v3 (Swift 5.6+): top-level "pins", each with "identity",
//     "location" (or the older "repositoryURL") and "state".
//   - v1 (Xcode 11-13): "object": {"pins": [...]}, each with "package",
//     "repositoryURL" and "state".
//
// The package identity for OSV is the repository URL: host and owner
// become the purl namespace, the repo basename the name. Pins without a
// version (branch pins) and non-URL locations (local path packages) are
// not inventoried: there is nothing to query.
package swift

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

type pin struct {
	Identity      string `json:"identity"`
	Package       string `json:"package"`
	Location      string `json:"location"`
	RepositoryURL string `json:"repositoryURL"`
	State         struct {
		Version string `json:"version"`
	} `json:"state"`
}

// Parse reads a Package.resolved document of either generation.
func Parse(b []byte) []extract.Package {
	var doc struct {
		Pins   []pin `json:"pins"`
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	pins := doc.Pins
	if len(pins) == 0 {
		pins = doc.Object.Pins
	}
	var pkgs []extract.Package
	for _, p := range pins {
		if p.State.Version == "" {
			continue
		}
		loc := p.Location
		if loc == "" {
			loc = p.RepositoryURL
		}
		ns, name, ok := repoIdentity(loc)
		if !ok {
			continue
		}
		pkgs = append(pkgs, extract.Package{
			Name:      name,
			Version:   p.State.Version,
			Ecosystem: "swift",
			Namespace: ns,
			Repo:      loc,
		})
	}
	return pkgs
}

// repoIdentity turns a repository location into the purl namespace (host
// plus everything before the repo name) and the repo name. Accepts
// https://host/owner/repo(.git) and git@host:owner/repo(.git); local
// paths and non-URLs yield ok=false.
func repoIdentity(loc string) (string, string, bool) {
	s := strings.TrimSpace(loc)
	s = strings.TrimSuffix(s, ".git")
	if rest, ok := strings.CutPrefix(s, "git@"); ok {
		s = "ssh://" + strings.Replace(rest, ":", "/", 1)
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh") {
		return "", "", false
	}
	path := strings.Trim(u.Path, "/")
	i := strings.LastIndex(path, "/")
	if i <= 0 || i == len(path)-1 {
		return "", "", false
	}
	return u.Host + "/" + path[:i], path[i+1:], true
}
