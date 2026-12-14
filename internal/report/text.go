package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

var severityOrder = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}

func severityRank(s string) int {
	for i, v := range severityOrder {
		if v == s {
			return len(severityOrder) - i
		}
	}
	return 0
}

// Text renders the human report: a header with the scan time and totals, then
// an ASCII table with one row per finding, grouped per component. It is the
// same output for `devsec-audit scan` and the GUI's plain-text report.
func Text(r *Report) string {
	var b strings.Builder

	src := r.Config
	if src == "" {
		src = "built-in defaults"
	}
	total := 0
	byPurl := map[string]sbom.Component{}
	if r.SBOM != nil {
		total = len(r.SBOM.Components)
		for _, c := range r.SBOM.Components {
			byPurl[c.PURL] = c
		}
	}

	fmt.Fprintln(&b, "devsec-audit report")
	if r.SBOM != nil && !r.SBOM.GeneratedAt.IsZero() {
		fmt.Fprintf(&b, "generated:  %s\n", r.SBOM.GeneratedAt.UTC().Format("2006-01-02 15:04:05 MST"))
	}
	fmt.Fprintf(&b, "config:     %s\n", src)
	fmt.Fprintf(&b, "components: %d\n", total)
	fmt.Fprintf(&b, "findings:   %d\n", len(r.Findings))

	if len(r.Findings) > 0 {
		var parts []string
		for _, s := range severityOrder {
			if n := countSeverity(r.Findings, s); n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, s))
			}
		}
		fmt.Fprintf(&b, "severity:   %s\n", strings.Join(parts, ", "))
	}

	type row struct {
		severity, id, component, summary string
	}
	rows := make([]row, 0, len(r.Findings))
	for _, f := range r.Findings {
		c, ok := byPurl[f.Component]
		comp := c.Name
		if !ok || comp == "" {
			comp = f.Component // component not in the SBOM: show the purl
		} else if c.Version != "" {
			comp += "@" + c.Version
		}
		rows = append(rows, row{f.Severity, f.ID, comp, f.Summary})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].component != rows[j].component {
			return rows[i].component < rows[j].component
		}
		if severityRank(rows[i].severity) != severityRank(rows[j].severity) {
			return severityRank(rows[i].severity) > severityRank(rows[j].severity)
		}
		return rows[i].id < rows[j].id
	})

	if len(rows) == 0 {
		fmt.Fprintln(&b, "\nno vulnerable components found")
		return b.String()
	}

	headers := []string{"SEVERITY", "ADVISORY", "COMPONENT", "SUMMARY"}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		w := []int{len(row.severity), len(row.id), len(row.component), len(shorten(row.summary, 56))}
		for i := range widths {
			if w[i] > widths[i] {
				widths[i] = w[i]
			}
		}
	}

	rule := func() string {
		var s strings.Builder
		s.WriteByte('+')
		for _, w := range widths {
			s.WriteString(strings.Repeat("-", w+2))
			s.WriteByte('+')
		}
		return s.String()
	}

	fmt.Fprintln(&b)
	fmt.Fprintln(&b, rule())
	fmt.Fprintln(&b, tableRow(headers, widths))
	fmt.Fprintln(&b, rule())
	for _, row := range rows {
		cells := []string{row.severity, row.id, row.component, shorten(row.summary, 56)}
		fmt.Fprintln(&b, tableRow(cells, widths))
	}
	fmt.Fprintln(&b, rule())
	return b.String()
}

func tableRow(cells []string, widths []int) string {
	var s strings.Builder
	for i, c := range cells {
		s.WriteString("| ")
		s.WriteString(c)
		s.WriteString(strings.Repeat(" ", widths[i]-len(c)+1))
	}
	s.WriteString("|")
	return s.String()
}

func countSeverity(fs []Finding, sev string) int {
	n := 0
	for _, f := range fs {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

// shorten keeps a summary to one table row.
func shorten(s string, n int) string {
	t := strings.Join(strings.Fields(s), " ")
	if len(t) > n {
		return t[:n-1] + "…"
	}
	return t
}
