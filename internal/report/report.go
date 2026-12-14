// Package report is the single artifact that flows through every optional
// stage: the normalized SBOM plus the accumulated findings.
package report

import (
	"sort"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Finding is one known vulnerability matched to a component.
type Finding struct {
	ID             string   `json:"id"`
	Source         string   `json:"source"`    // osv, github, nvd, ...
	Component      string   `json:"component"` // purl of the affected component
	Severity       string   `json:"severity"`
	Summary        string   `json:"summary,omitempty"`
	FixedVersion   string   `json:"fixed_version,omitempty"`
	References     []string `json:"references,omitempty"`
	Aliases        []string `json:"aliases,omitempty"`          // other ids for the same advisory (GHSA <-> CVE)
	KnownExploited bool     `json:"known_exploited,omitempty"` // in CISA's Known Exploited Vulnerabilities catalog
	PublicExploit  bool     `json:"public_exploit,omitempty"`  // a working public exploit exists (Exploit-DB)
	EPSS           float64  `json:"epss,omitempty"`            // FIRST.org exploitation probability in [0,1], next 30 days
}

// Report is passed to every downstream stage. Config records the config
// file it was produced from and Tool the binary that produced it, both as
// provenance.
type Report struct {
	Config   string     `json:"config,omitempty"`
	Tool     string     `json:"tool,omitempty"`
	SBOM     *sbom.SBOM `json:"sbom"`
	Findings []Finding  `json:"findings"`
	Warnings []Warning  `json:"warnings,omitempty"`
}

// Warning is a caution that is not a vulnerability: something could not be
// verified (a private source repository, an unknown-coverage ecosystem).
type Warning struct {
	Component string `json:"component"` // purl of the component the caution is about
	Reason    string `json:"reason"`
}

// Add appends findings.
func (r *Report) Add(fs ...Finding) { r.Findings = append(r.Findings, fs...) }

// AddWarnings appends cautions.
func (r *Report) AddWarnings(ws ...Warning) { r.Warnings = append(r.Warnings, ws...) }

// SortFindings orders the findings deterministically (component, worst
// severity first, id), so two identical scans produce identical JSON.
func (r *Report) SortFindings() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		return a.ID < b.ID
	})
}
