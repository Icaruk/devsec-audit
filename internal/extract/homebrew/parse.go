// Pure parsing of `brew list --json --versions` output. Both shapes ride
// in one document: formulae use "name", casks use "token" and carry
// cask-style versions with trailing junk ("3.39.16,6jfPuXZimW,a") — the
// comma part is not a version. Testdata is the real output of the
// reference machine (128 formulae, 4 casks including the junk version).
package homebrew

import (
	"encoding/json"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

type listDoc struct {
	Formulae []struct {
		Name     string   `json:"name"`
		Versions []string `json:"versions"`
	} `json:"formulae"`
	Casks []struct {
		Token    string   `json:"token"`
		Versions []string `json:"versions"`
	} `json:"casks"`
}

// Parse turns one brew list JSON document into packages. Multiple
// installed versions of the same formula become separate components:
// normalize dedups by purl, and an old kept version is real attack
// surface.
func Parse(b []byte) []extract.Package {
	var doc listDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	var pkgs []extract.Package
	for _, f := range doc.Formulae {
		for _, v := range f.Versions {
			pkgs = append(pkgs, extract.Package{
				Name: f.Name, Version: cleanVersion(v), Ecosystem: "homebrew",
				Source: "brew formula",
			})
		}
	}
	for _, c := range doc.Casks {
		for _, v := range c.Versions {
			pkgs = append(pkgs, extract.Package{
				Name: c.Token, Version: cleanVersion(v), Ecosystem: "homebrew",
				Source: "brew cask",
			})
		}
	}
	return pkgs
}

// cleanVersion drops cask junk ("3.39.16,6jfPuXZimW,a" -> "3.39.16") and
// formula revisions ("26.15.1_2" -> "26.15.1"): neither compares against
// upstream versions.
func cleanVersion(v string) string {
	if i := strings.IndexByte(v, ','); i > 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '_'); i > 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}
