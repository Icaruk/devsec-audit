//go:build hosttest

package apps

import (
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Windows reality check: the real Program Files walk, read-only. Whatever
// catalog apps are installed must come back with a version read from
// their VERSIONINFO resource.
func TestCollectHost(t *testing.T) {
	pkgs, err := New().Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]extract.Package{}
	for _, p := range pkgs {
		if p.Version == "" {
			t.Errorf("%s collected without a version: %+v", p.Name, p)
		}
		if p.Source == "" {
			t.Errorf("%s collected without provenance: %+v", p.Name, p)
		}
		byName[p.Name] = p
	}
	t.Logf("apps: %d found (%v)", len(pkgs), keys(byName))
	// Not an assertion on WHICH apps exist: only that whatever was found
	// is well-formed. On a bare machine zero apps is a valid answer.
}

func keys(m map[string]extract.Package) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}
