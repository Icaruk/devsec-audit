package export

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// export_file is what the GUI's "JSON" report uses, so it must write a report
// that parses back.
func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "report.json")
	rep := &report.Report{
		Config:   "cfg.yaml",
		SBOM:     &sbom.SBOM{Components: []sbom.Component{{Name: "x", Version: "1.0.0", PURL: "pkg:npm/x@1.0.0"}}},
		Findings: []report.Finding{{ID: "GHSA-1", Severity: report.SeverityHigh, Component: "pkg:npm/x@1.0.0"}},
	}
	if err := File(context.Background(), rep, path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var back report.Report
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("written report is not JSON: %v", err)
	}
	if back.Config != "cfg.yaml" || len(back.Findings) != 1 || back.Findings[0].ID != "GHSA-1" {
		t.Errorf("round trip lost data: %+v", back)
	}
}
