package task

import (
	"context"
	"fmt"

	"github.com/devsec-audit/devsec-audit/internal/config"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"golang.org/x/sync/errgroup"
)

// parallel runs its child steps concurrently.
func init() { Register("parallel", parallelTask{}) }

type parallelTask struct{}

// Run fans the child steps out with an errgroup. They are validated first so
// a bad config never launches a partial fan-out.
//
// ponytail: child steps run concurrently and must only READ rep, never
// mutate it. Export tasks serialize and ship; audit parallelizes its own
// sources internally, so nothing nests a mutating task here.
func (parallelTask) Run(ctx context.Context, rep *report.Report, params map[string]any) error {
	steps, err := childSteps(params["steps"])
	if err != nil {
		return err
	}
	for _, step := range steps {
		if registry[step.Type] == nil {
			return fmt.Errorf("parallel: unknown task %q", step.Type)
		}
	}
	g, ctx := errgroup.WithContext(ctx)
	for _, step := range steps {
		step := step
		t := registry[step.Type]
		g.Go(func() error {
			if err := t.Run(ctx, rep, step.Params); err != nil {
				return fmt.Errorf("parallel %q: %w", step.Type, err)
			}
			return nil
		})
	}
	return g.Wait()
}

// childSteps decodes the `steps` param of a parallel stage into config steps.
func childSteps(v any) ([]config.Step, error) {
	items, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("parallel: %q must be a list", "steps")
	}
	steps := make([]config.Step, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("parallel: each step must be a map")
		}
		step := config.Step{Type: text(m, "type")}
		if p, ok := m["params"].(map[string]any); ok {
			step.Params = p
		}
		steps = append(steps, step)
	}
	return steps, nil
}
