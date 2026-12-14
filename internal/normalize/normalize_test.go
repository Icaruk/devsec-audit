package normalize

import (
	"strings"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// The same package coming from two managers is one component (same purl),
// and output is sorted by purl so it is stable run to run.
func TestNormalizeDedupesAndSorts(t *testing.T) {
	bom := Normalize([]extract.Package{
		{Name: "b", Version: "1.0.0", Ecosystem: "npm", Source: "npm-global"},
		{Name: "a", Version: "2.0.0", Ecosystem: "cargo"},
		{Name: "b", Version: "1.0.0", Ecosystem: "pnpm", Source: "pnpm-global"},
	})
	if len(bom.Components) != 2 {
		t.Fatalf("got %d components, want 2: %+v", len(bom.Components), bom.Components)
	}
	if bom.Components[0].PURL != "pkg:cargo/a@2.0.0" || bom.Components[1].PURL != "pkg:npm/b@1.0.0" {
		t.Errorf("not deduped/sorted: %+v", bom.Components)
	}
	sources := bom.Components[1].Sources
	if len(sources) != 2 || sources[0] != "npm-global" || sources[1] != "pnpm-global" {
		t.Errorf("both sources of the duplicate expected, got %+v", sources)
	}
	if bom.GeneratedAt.IsZero() {
		t.Error("GeneratedAt not set")
	}
}

// Different versions are different components; ecosystems mapping to the
// same purl type collide (npm and pnpm are both pkg:npm), those mapping to
// different ones do not (go is pkg:golang, dpkg is pkg:deb).
func TestNormalizeVersionsAndPurlTypes(t *testing.T) {
	bom := Normalize([]extract.Package{
		{Name: "x", Version: "1.0.0", Ecosystem: "npm"},
		{Name: "x", Version: "2.0.0", Ecosystem: "npm"},
		{Name: "y", Version: "1.0.0", Ecosystem: "go"},
		{Name: "y", Version: "1.0.0", Ecosystem: "dpkg"},
	})
	var got []string
	for _, c := range bom.Components {
		got = append(got, c.PURL)
	}
	want := "pkg:deb/y@1.0.0,pkg:golang/y@1.0.0,pkg:npm/x@1.0.0,pkg:npm/x@2.0.0"
	if strings.Join(got, ",") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
}

func TestNormalizeEmpty(t *testing.T) {
	bom := Normalize(nil)
	if bom == nil || len(bom.Components) != 0 {
		t.Fatalf("got %+v, want an empty SBOM", bom)
	}
}

// A component seen once must still carry its installed state (every
// extension version is a unique purl, so duplicates never merge).
func TestNormalizeKeepsInstalled(t *testing.T) {
	no := false
	bom := Normalize([]extract.Package{
		{Name: "x.y", Version: "1", Ecosystem: "vscode", Installed: &no},
	})
	if bom.Components[0].Installed == nil || *bom.Components[0].Installed {
		t.Errorf("installed=false must survive, got %+v", bom.Components[0].Installed)
	}
	yes := true
	bom = Normalize([]extract.Package{
		{Name: "x.y", Version: "1", Ecosystem: "vscode", Installed: &yes},
		{Name: "x.y", Version: "1", Ecosystem: "vscode", Installed: &no}, // leftover of the same version
	})
	if bom.Components[0].Installed == nil || !*bom.Components[0].Installed {
		t.Errorf("any installed copy wins, got %+v", bom.Components[0].Installed)
	}
}

// Sources dedupe, sort and cap at 3 with a "+N more" marker, so a module
// linked into dozens of binaries stays readable and the report is stable.
func TestNormalizeCapsSources(t *testing.T) {
	bom := Normalize([]extract.Package{
		{Name: "m", Version: "1", Ecosystem: "go", Source: "bin3.exe"},
		{Name: "m", Version: "1", Ecosystem: "go", Source: "bin1.exe"},
		{Name: "m", Version: "1", Ecosystem: "go", Source: "bin2.exe"},
		{Name: "m", Version: "1", Ecosystem: "go", Source: "bin4.exe"},
		{Name: "m", Version: "1", Ecosystem: "go", Source: "bin1.exe"}, // duplicate
	})
	c := bom.Components[0]
	want := []string{"bin1.exe", "bin2.exe", "bin3.exe", "+1 more"}
	if len(c.Sources) != len(want) {
		t.Fatalf("got %v, want %v", c.Sources, want)
	}
	for i, s := range want {
		if c.Sources[i] != s {
			t.Errorf("sources[%d] = %q, want %q", i, c.Sources[i], s)
		}
	}
}
