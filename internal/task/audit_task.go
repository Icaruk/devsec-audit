package task

import (
	"context"
	"fmt"
	"sync"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/audit/epss"
	"github.com/devsec-audit/devsec-audit/internal/audit/exploitdb"
	"github.com/devsec-audit/devsec-audit/internal/audit/kev"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"golang.org/x/sync/errgroup"
)

// audit runs the configured sources in parallel and appends the findings.
// `sources` defaults to every registered source.
func init() { Register("audit", auditTask{}) }

type auditTask struct{}

func (auditTask) Run(ctx context.Context, rep *report.Report, params map[string]any) error {
	sources := list(params["sources"])
	if len(sources) == 0 {
		sources = audit.All()
	}
	var (
		mu      sync.Mutex
		all     []report.Finding
		warnings []report.Warning
	)
	g, ctx := errgroup.WithContext(ctx)
	for _, name := range sources {
		name := name
		src := audit.Get(name)
		if src == nil {
			return fmt.Errorf("unknown audit source %q", name)
		}
		g.Go(func() error {
			notify(ctx, "audit", name, false)
			res, err := src.Audit(ctx, rep.SBOM)
			if err != nil {
				return fmt.Errorf("audit %s: %w", name, err)
			}
			mu.Lock()
			all = append(all, res.Findings...)
			warnings = append(warnings, res.Warnings...)
			mu.Unlock()
			notify(ctx, "audit", name, true)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	// Enrichment rides at the end of the audit stage: the KEV catalog flags
	// known-exploited CVEs (by id or alias), and EPSS attaches FIRST.org's
	// exploitation probability. Both best-effort, offline-safe.
	var cves []string
	for _, f := range all {
		cves = append(cves, f.ID)
		cves = append(cves, f.Aliases...)
	}
	if idx := kev.Index(ctx, nil); idx != nil {
		kev.Enrich(all, idx)
	}
	if idx := epss.Scores(ctx, nil, cves); idx != nil {
		epss.Enrich(all, idx)
	}
	// Exploit-DB: a public exploit exists for these advisories.
	if idx := exploitdb.Index(ctx, nil); idx != nil {
		exploitdb.Enrich(all, idx)
	}
	rep.Add(all...)
	rep.AddWarnings(warnings...)
	return nil
}
