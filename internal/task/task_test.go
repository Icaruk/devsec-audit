package task

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/config"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// fakeCollector returns a fixed set of packages.
type fakeCollector struct {
	eco  string
	pkgs []extract.Package
}

func (f fakeCollector) Ecosystem() string { return f.eco }
func (f fakeCollector) Collect(context.Context) ([]extract.Package, error) {
	return f.pkgs, nil
}

// fakeSource returns a fixed finding per component.
type fakeSource struct{ name string }

func (f fakeSource) Name() string { return f.name }
func (f fakeSource) Audit(context.Context, *sbom.SBOM) (audit.Result, error) {
	return audit.Result{Findings: []report.Finding{{ID: "FAKE-1", Source: f.name, Component: "pkg:npm/x@1.0.0", Severity: report.SeverityHigh}}}, nil
}

// fakeTask records its name in the report as a finding, so order is visible.
type fakeTask struct{ name string }

func (f fakeTask) Run(context.Context, *report.Report, map[string]any) error {
	return nil
}

func newFakeCollector(t *testing.T, eco string, pkgs ...extract.Package) {
	t.Helper()
	extract.Register(fakeCollector{eco: eco, pkgs: pkgs})
}

func TestRunnerExtractNormalize(t *testing.T) {
	newFakeCollector(t, "test-extract",
		extract.Package{Name: "x", Version: "1.0.0", Ecosystem: "npm"},
		extract.Package{Name: "x", Version: "1.0.0", Ecosystem: "npm"},
		extract.Package{Name: "y", Version: "2.0.0", Ecosystem: "npm"},
	)
	cfg := &config.Config{Extract: config.Extract{Ecosystems: []string{"test-extract"}}}
	cfg.Path = "cfg.yaml"

	rep, err := NewRunner(cfg).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.SBOM.Components) != 2 {
		t.Errorf("got %d components, want 2 (duplicate collapsed): %+v", len(rep.SBOM.Components), rep.SBOM.Components)
	}
	if rep.Config != "cfg.yaml" {
		t.Errorf("config provenance lost: %q", rep.Config)
	}
	if rep.Findings == nil || len(rep.Findings) != 0 {
		t.Errorf("findings must be an empty slice, got %#v", rep.Findings)
	}
}

func TestRunnerUnknownTask(t *testing.T) {
	cfg := &config.Config{
		Extract:  config.Extract{Ecosystems: []string{"test-none"}},
		Pipeline: []config.Step{{Type: "nope"}},
	}
	_, err := NewRunner(cfg).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown task") {
		t.Fatalf("got %v, want unknown task error", err)
	}
}

func TestRunnerStagesRunInOrder(t *testing.T) {
	var order []string
	Register("test-order-a", orderTask{&order, "a"})
	Register("test-order-b", orderTask{&order, "b"})

	cfg := &config.Config{
		Extract:  config.Extract{Ecosystems: []string{"test-none"}},
		Pipeline: []config.Step{{Type: "test-order-a"}, {Type: "test-order-b"}},
	}
	if _, err := NewRunner(cfg).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "a,b" {
		t.Errorf("got order %v, want a,b", order)
	}
}

type orderTask struct {
	order *[]string
	name  string
}

func (o orderTask) Run(context.Context, *report.Report, map[string]any) error {
	*o.order = append(*o.order, o.name)
	return nil
}

func TestAuditTask(t *testing.T) {
	audit.Register(fakeSource{name: "test-source"})
	rep := &report.Report{SBOM: &sbom.SBOM{}}
	if err := (auditTask{}).Run(context.Background(), rep, map[string]any{"sources": []any{"test-source"}}); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].ID != "FAKE-1" {
		t.Errorf("got %+v", rep.Findings)
	}
}

func TestAuditTaskUnknownSource(t *testing.T) {
	rep := &report.Report{SBOM: &sbom.SBOM{}}
	err := (auditTask{}).Run(context.Background(), rep, map[string]any{"sources": []any{"nope"}})
	if err == nil || !strings.Contains(err.Error(), "unknown audit source") {
		t.Fatalf("got %v", err)
	}
}

// Runner reports progress as items start and finish, through OnProgress.
func TestRunnerProgress(t *testing.T) {
	newFakeCollector(t, "test-prog", extract.Package{Name: "x", Version: "1.0.0", Ecosystem: "test-prog"})
	audit.Register(fakeSource{name: "test-prog-src"})

	cfg := &config.Config{
		Extract:  config.Extract{Ecosystems: []string{"test-prog"}},
		Pipeline: []config.Step{{Type: "audit", Params: map[string]any{"sources": []any{"test-prog-src"}}}},
	}
	var events []string
	r := NewRunner(cfg)
	r.OnProgress = func(stage, item string, done bool) {
		events = append(events, fmt.Sprintf("%s/%s/%v", stage, item, done))
	}
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(events, ", ")
	for _, want := range []string{"extract/test-prog/false", "extract/test-prog/true", "audit/test-prog-src/false", "audit/test-prog-src/true"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing progress event %q in [%s]", want, joined)
		}
	}
}

// parallel really runs the child steps: two files are written from one stage,
// and a bad config never launches a partial fan-out.
func TestParallelTask(t *testing.T) {
	dir := t.TempDir()
	steps := []any{
		map[string]any{"type": "export_file", "params": map[string]any{"path": filepath.Join(dir, "a.json")}},
		map[string]any{"type": "export_file", "params": map[string]any{"path": filepath.Join(dir, "b.json")}},
	}
	rep := &report.Report{SBOM: &sbom.SBOM{}, Findings: []report.Finding{}}
	if err := (parallelTask{}).Run(context.Background(), rep, map[string]any{"steps": steps}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a.json", "b.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || len(b) == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}
}

func TestParallelTaskBadConfig(t *testing.T) {
	rep := &report.Report{SBOM: &sbom.SBOM{}}
	for _, tc := range []struct {
		name   string
		params map[string]any
		want   string
	}{
		{"not a list", map[string]any{"steps": "nope"}, "must be a list"},
		{"unknown child", map[string]any{"steps": []any{map[string]any{"type": "nope"}}}, `unknown task "nope"`},
		{"child not a map", map[string]any{"steps": []any{"nope"}}, "each step must be a map"},
	} {
		err := (parallelTask{}).Run(context.Background(), rep, tc.params)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestParams(t *testing.T) {
	p := map[string]any{
		"s":   "one",
		"l":   []any{"a", "b", 3.0},
		"ls":  []string{"c"},
		"bad": 3.0,
	}
	if got := text(p, "s"); got != "one" {
		t.Errorf("text: %q", got)
	}
	if got := text(p, "missing"); got != "" {
		t.Errorf("text missing: %q", got)
	}
	if got := list(p["l"]); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("list []any: %v", got)
	}
	if got := list(p["ls"]); len(got) != 1 {
		t.Errorf("list []string: %v", got)
	}
	if got := list(p["s"]); len(got) != 1 || got[0] != "one" {
		t.Errorf("list string: %v", got)
	}
	if got := list(p["bad"]); got != nil {
		t.Errorf("list neither: %v", got)
	}
}
