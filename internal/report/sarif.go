package report

import (
	sarifreport "github.com/owenrumney/go-sarif/v3/pkg/report"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v22/sarif"
)

// WriteSARIF writes the findings as a SARIF 2.1.0 report to path.
func WriteSARIF(r *Report, path string) error {
	rep := sarifreport.NewV22Report()
	run := sarif.NewRunWithInformationURI("devsec-audit", "https://github.com/devsec-audit/devsec-audit")

	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !seen[f.ID] {
			run.AddRule(f.ID).WithDescription(f.Summary)
			seen[f.ID] = true
		}
		run.CreateResultForRule(f.ID).
			WithLevel(sarifLevel(f.Severity)).
			WithMessage(sarif.NewTextMessage(f.Summary)).
			AddLocation(sarif.NewLocationWithPhysicalLocation(
				sarif.NewPhysicalLocation().
					WithArtifactLocation(sarif.NewSimpleArtifactLocation(f.Component)),
			))
	}

	rep.AddRun(run)
	return rep.WriteFile(path)
}

func sarifLevel(severity string) string {
	switch severity {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
