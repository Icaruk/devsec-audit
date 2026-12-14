package report

import (
	"strings"
	"testing"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

func testTime() time.Time {
	return time.Date(2026, 12, 8, 21, 14, 0, 0, time.UTC)
}

func sampleReport() *Report {
	return &Report{
		Config: "cfg.yaml",
		SBOM: &sbom.SBOM{
			GeneratedAt: testTime(),
			Components: []sbom.Component{
				{Name: "x", Version: "1.0.0", PURL: "pkg:npm/x@1.0.0"},
				{Name: "docker/cli", Version: "20.10.20", PURL: "pkg:golang/github.com%2Fdocker%2Fcli@20.10.20"},
			},
		},
		Findings: []Finding{
			{ID: "GO-2026-4610", Severity: SeverityMedium, Component: "pkg:golang/github.com%2Fdocker%2Fcli@20.10.20"},
			{ID: "GHSA-1", Severity: SeverityCritical, Component: "pkg:npm/x@1.0.0", Summary: "Prototype   Pollution\nin x"},
		},
	}
}

func TestText(t *testing.T) {
	got := Text(sampleReport())
	for _, want := range []string{
		"devsec-audit report",
		"generated:  ",
		"config:     cfg.yaml",
		"components: 2",
		"findings:   2",
		"severity:   1 critical, 1 medium",
		"no vulnerable components found", // must NOT appear
	} {
		if want == "no vulnerable components found" {
			if strings.Contains(got, want) {
				t.Errorf("empty-state line leaked into a report with findings")
			}
			continue
		}
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	// The table must show the human name@version, not the URL-encoded purl.
	if !strings.Contains(got, "docker/cli@20.10.20") || strings.Contains(got, "%2F") {
		t.Errorf("component column not decoded:\n%s", got)
	}
	// One finding per row, summary unescaped and on its row.
	if !strings.Contains(got, "GHSA-1") || !strings.Contains(got, "Prototype Pollution in x") {
		t.Errorf("finding rows missing:\n%s", got)
	}
	// It is a table: header rule with + corners.
	if !strings.Contains(got, "| SEVERITY |") || !strings.Contains(got, "| critical |") {
		t.Errorf("table rows missing:\n%s", got)
	}
}

func TestTextEmpty(t *testing.T) {
	got := Text(&Report{})
	if !strings.Contains(got, "no vulnerable components found") {
		t.Errorf("got:\n%s", got)
	}
	if strings.Contains(got, "+----") {
		t.Errorf("an empty report must not draw a table:\n%s", got)
	}
}
