package osv

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// vuln is the subset of the OSV vulnerability schema that becomes a finding.
type vuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Details  string `json:"details"`
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Score string `json:"score"` // CVSS vector
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected   []affected `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// versionRanges is the OSV range list shared by `affected` and the
// bounding check below; one definition, not two anonymous copies.
type versionRanges []struct {
	Type string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"events"`
}

type affected struct {
	Versions []string      `json:"versions"`
	Ranges   versionRanges `json:"ranges"`
}

// Parse reads an OSV query response for one component and returns a finding
// per vulnerability that affects the given version.
func Parse(r io.Reader, component, version string) ([]report.Finding, error) {
	var out struct {
		Vulns []vuln `json:"vulns"`
	}
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, err
	}
	fs := make([]report.Finding, 0, len(out.Vulns))
	for _, v := range out.Vulns {
		if !vulnAffects(v, version) {
			continue
		}
		summary := v.Summary
		if summary == "" {
			summary = v.Details
		}
		fs = append(fs, report.Finding{
			ID:             v.ID,
			Source:         "osv",
			Component:      component,
			Severity:       severity(v.DatabaseSpecific.Severity),
			Summary:        summary,
			FixedVersion:   firstFixed(v.Affected),
			References:     referenceURLs(v.References),
			Aliases:        v.Aliases,
		})
	}
	return fs, nil
}

// severity maps OSV's labels to the report's. Unknown becomes "medium":
// a vulnerability with no rated severity is not a low one.
func severity(s string) string {
	switch s {
	case "LOW":
		return report.SeverityLow
	case "MODERATE", "MEDIUM":
		return report.SeverityMedium
	case "HIGH":
		return report.SeverityHigh
	case "CRITICAL":
		return report.SeverityCritical
	default:
		return report.SeverityMedium
	}
}

func firstFixed(list []affected) string {
	for _, a := range list {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}

func referenceURLs(refs []struct {
	URL string `json:"url"`
}) []string {
	urls := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.URL != "" {
			urls = append(urls, r.URL)
		}
	}
	return urls
}

// vulnAffects decides whether a returned vulnerability really covers the
// queried version. OSV's own matcher says yes too often: the malicious-
// packages entries pin exact versions AND carry an open ECOSYSTEM range
// ("introduced": "0", no end) that matches every version, so their query
// answers MAL-... for 9.9.9 (verified live). When a block pins exact
// versions and no range event bounds anything, the pinned list is the truth.
func vulnAffects(v vuln, version string) bool {
	if version == "" || len(v.Affected) == 0 {
		return true
	}
	for _, a := range v.Affected {
		if len(a.Versions) == 0 || boundsVersion(a.Ranges) || versionIn(a.Versions, version) {
			return true
		}
	}
	return false
}

// boundsVersion reports whether some range narrows versions for real: a
// fixed or last_affected event. An open "introduced: 0" range matches all
// versions and carries no information.
func boundsVersion(rs versionRanges) bool {
	for _, r := range rs {
		for _, e := range r.Events {
			if e.Fixed != "" || e.LastAffected != "" {
				return true
			}
		}
	}
	return false
}

func versionIn(list []string, version string) bool {
	for _, v := range list {
		if strings.TrimPrefix(v, "v") == version {
			return true
		}
	}
	return false
}
