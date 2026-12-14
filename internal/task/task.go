// Package task runs the pipeline: the mandatory extract + normalize stages,
// then the optional stages listed in the config, in order. Each stage lives
// in its own file; collectors and audit sources are wired in wire.go.
package task

import (
	"context"
	"fmt"
	"sync"

	"github.com/devsec-audit/devsec-audit/internal/appversion"
	"github.com/devsec-audit/devsec-audit/internal/audit/osv"
	"github.com/devsec-audit/devsec-audit/internal/config"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/normalize"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"golang.org/x/sync/errgroup"
)

// Task is one optional pipeline stage. It receives the accumulating report
// and its own params from the config file.
type Task interface {
	Run(ctx context.Context, rep *report.Report, params map[string]any) error
}

var registry = map[string]Task{}

// Register adds a task type under the name used as `type:` in the config.
func Register(name string, t Task) { registry[name] = t }

// Runner executes the full pipeline.
type Runner struct {
	cfg *config.Config

	// OnProgress, when set, is called as the pipeline advances: stage
	// ("extract"/"audit"), the item being worked on, and whether it just
	// finished. The GUI turns this into a checklist; the CLI ignores it.
	OnProgress func(stage, item string, done bool)
}

// NewRunner builds a runner for a config. It also opens the audit cache once
// (TTL from the config, 24h by default, 0 disables).
func NewRunner(cfg *config.Config) *Runner {
	if ttl, err := cfg.CacheTTL(); err == nil {
		osv.Configure(ttl, cfg.CachePath())
	}
	return &Runner{cfg: cfg}
}

// Run performs extract -> normalize, then the optional stages in order.
func (r *Runner) Run(ctx context.Context) (*report.Report, error) {
	ctx = withProgress(ctx, r.OnProgress)
	rep := &report.Report{Findings: []report.Finding{}, Config: r.cfg.Path}

	pkgs, err := collect(ctx, r.cfg.Extract.Ecosystems)
	if err != nil {
		return nil, err
	}
	rep.SBOM = normalize.Normalize(pkgs)
	rep.Tool = "devsec-audit/" + appversion.Version

	for _, step := range r.cfg.Pipeline {
		t := registry[step.Type]
		if t == nil {
			return nil, fmt.Errorf("unknown task %q", step.Type)
		}
		if err := t.Run(ctx, rep, step.Params); err != nil {
			return nil, fmt.Errorf("task %q: %w", step.Type, err)
		}
	}
	rep.SortFindings()
	return rep, nil
}

// collect runs the mandatory extract stage, gathering every requested
// ecosystem in parallel.
func collect(ctx context.Context, ecosystems []string) ([]extract.Package, error) {
	if len(ecosystems) == 0 {
		ecosystems = extract.All()
	}
	var (
		mu  sync.Mutex
		out []extract.Package
	)
	g, ctx := errgroup.WithContext(ctx)
	for _, eco := range ecosystems {
		eco := eco
		col := extract.Get(eco)
		if col == nil {
			continue
		}
		g.Go(func() error {
			notify(ctx, "extract", eco, false)
			pkgs, err := col.Collect(ctx)
			if err != nil {
				return fmt.Errorf("extract %s: %w", eco, err)
			}
			mu.Lock()
			out = append(out, pkgs...)
			mu.Unlock()
			notify(ctx, "extract", eco, true)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}
