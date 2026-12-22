package compromised

import (
	"context"
	"strings"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

func TestParseList(t *testing.T) {
	doc := []byte(`# header comment
@ensdomains/thorin:0.6.51
npm:chalk:5.6.4
pypi:agent-framework:1.26.1
composer:vendor/pkg:2.0.0
crates:dsa-hello:*
every:versions:*:with:colons
not-a-package-line

# trailing comment
`)
	list := ParseList(doc)
	if len(list) != 6 {
		t.Fatalf("parsed %d entries, want 6: %+v", len(list), list)
	}
	byName := map[string]IOC{}
	for _, ioc := range list {
		byName[ioc.Name] = ioc
	}
	// Bare lines are npm, cut at the FIRST colon: a scoped name keeps its
	// scope, everything after the first colon is the version.
	if ioc := byName["@ensdomains/thorin"]; ioc.Ecosystem != "npm" || ioc.Version != "0.6.51" {
		t.Errorf("bare scoped npm wrong: %+v", ioc)
	}
	if ioc := byName["chalk"]; ioc.Ecosystem != "npm" || ioc.Version != "5.6.4" {
		t.Errorf("npm prefix wrong: %+v", ioc)
	}
	if ioc := byName["agent-framework"]; ioc.Ecosystem != "pypi" {
		t.Errorf("pypi prefix wrong: %+v", ioc)
	}
	if ioc := byName["vendor/pkg"]; ioc.Ecosystem != "composer" || ioc.Version != "2.0.0" {
		t.Errorf("composer prefix wrong: %+v", ioc)
	}
	if ioc := byName["dsa-hello"]; ioc.Version != "*" {
		t.Errorf("wildcard wrong: %+v", ioc)
	}
	// Deterministic order: sorted by ecosystem, then name.
	for i := 1; i < len(list); i++ {
		if list[i-1].Name > list[i].Name && list[i-1].Ecosystem == list[i].Ecosystem {
			t.Fatalf("not sorted: %+v", list[i-1:i+1])
		}
	}
}

func TestParseListEmpty(t *testing.T) {
	if list := ParseList([]byte("# only comments\n\n")); len(list) != 0 {
		t.Errorf("comments produced %+v", list)
	}
}

func TestIndexMatching(t *testing.T) {
	list := ParseList([]byte(
		"@scope/comp:1.2.3\nwild:*\npypi:numpy-mal:9.9.9\ncomposer:evil/pkg:2.0.0\ncrates:bad-crate:0.1.0\n"))
	idx := buildIndex(list)
	cases := []struct {
		eco, name, ver string
		want           bool
	}{
		// npm family collectors all reach the npm entries.
		{"npm", "@scope/comp", "1.2.3", true},
		{"pnpm", "@scope/comp", "1.2.3", true},
		{"yarn", "@scope/comp", "1.2.3", true},
		{"bun", "@scope/comp", "1.2.3", true},
		// Exact version required otherwise.
		{"npm", "@scope/comp", "1.2.4", false},
		// Wildcard matches every version...
		{"npm", "wild", "0.0.1", true},
		{"pip", "numpy-mal", "9.9.9", true},
		{"poetry", "numpy-mal", "9.9.9", true},
		{"composer", "evil/pkg", "2.0.0", true},
		{"cargo", "bad-crate", "0.1.0", true},
		// ...except npm's delisting tombstone.
		{"npm", "wild", "0.0.1-security", false},
		// No cross-ecosystem matches.
		{"npm", "numpy-mal", "9.9.9", false},
		{"pip", "@scope/comp", "1.2.3", false},
		{"composer", "evil/pkg", "2.0.1", false},
	}
	for _, c := range cases {
		if got := idx.compromised(c.eco, c.name, c.ver); got != c.want {
			t.Errorf("compromised(%s, %s, %s) = %v, want %v", c.eco, c.name, c.ver, got, c.want)
		}
	}
}

// End to end: a matching component produces one high finding with the
// sanitized stable id and the feed URL as provenance.
func TestAudit(t *testing.T) {
	old := list
	list = ParseList([]byte("@scope/comp:1.2.3\nwild:*"))
	t.Cleanup(func() { list = old })

	res, err := Source{}.Audit(context.Background(), &sbom.SBOM{Components: []sbom.Component{
		{Name: "@scope/comp", Version: "1.2.3", Ecosystem: "npm", PURL: "pkg:npm/%40scope%2Fcomp@1.2.3"},
		{Name: "wild", Version: "3.4.5", Ecosystem: "pnpm", PURL: "pkg:npm/wild@3.4.5"},
		{Name: "clean", Version: "1.0.0", Ecosystem: "npm", PURL: "pkg:npm/clean@1.0.0"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("got %+v, want 2 findings", res.Findings)
	}
	byID := map[string]report.Finding{}
	for _, f := range res.Findings {
		byID[f.ID] = f
	}
	wantScoped := "COMPROMISED-" + sanitize("npm-@scope/comp")
	if _, ok := byID[wantScoped]; !ok {
		t.Fatalf("scoped finding id: want %q, got %v", wantScoped, keys(byID))
	}
	if _, ok := byID["COMPROMISED-pnpm-wild"]; !ok {
		t.Fatalf("wildcard finding missing: %v", keys(byID))
	}
	for _, f := range res.Findings {
		if f.Severity != report.SeverityHigh || f.Source != "compromised" {
			t.Errorf("finding shape wrong: %+v", f)
		}
		if !strings.Contains(f.References[0], "compromised-packages.txt") {
			t.Errorf("provenance lost: %+v", f)
		}
	}
}

func TestAuditEmptyFeedWarns(t *testing.T) {
	old := list
	list = nil
	t.Cleanup(func() { list = old })
	res, err := Source{}.Audit(context.Background(), &sbom.SBOM{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "empty") {
		t.Fatalf("empty feed must warn: %+v", res.Warnings)
	}
}

// The generated feed: sane shape, thousands of entries, all fields set.
func TestGeneratedData(t *testing.T) {
	if generatedAt == "" || listSource == "" {
		t.Fatal("data.go missing generation metadata")
	}
	if len(list) < 5000 {
		t.Fatalf("generated feed carries %d entries, the live list has thousands: rerun cmd/iocsync", len(list))
	}
	ecos := map[string]bool{"npm": true, "pypi": true, "composer": true, "crates": true}
	for _, ioc := range list {
		if !ecos[ioc.Ecosystem] || ioc.Name == "" || ioc.Version == "" {
			t.Fatalf("broken entry: %+v", ioc)
		}
	}
	if _, ok := ecoToComponents["npm"]; !ok {
		t.Fatal("ecosystem map broken")
	}
}

func keys(m map[string]report.Finding) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}
