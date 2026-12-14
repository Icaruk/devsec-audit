package epss

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// testdata/response.json: the real FIRST.org response for two CVEs
// (numbers come as decimal strings, not floats).
func TestParseRealResponse(t *testing.T) {
	b, err := os.ReadFile("testdata/response.json")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	log4shell := entries[1]
	if log4shell.CVE != "CVE-2021-44228" || log4shell.EPSS < 0.99 || log4shell.Percentile != 1 {
		t.Errorf("log4shell score wrong: %+v", log4shell)
	}
}

// Enrichment flags by id or alias and skips what has no score.
func TestEnrich(t *testing.T) {
	idx := map[string]Entry{"CVE-2021-44228": {CVE: "CVE-2021-44228", EPSS: 0.99999}}
	fs := []report.Finding{
		{ID: "CVE-2021-44228"},
		{ID: "GHSA-x", Aliases: []string{"cve-2021-44228"}},
		{ID: "GHSA-unrelated"},
	}
	if n := Enrich(fs, idx); n != 2 {
		t.Fatalf("got %d scored, want 2", n)
	}
	if fs[0].EPSS != 0.99999 || fs[1].EPSS != 0.99999 || fs[2].EPSS != 0 {
		t.Errorf("scores wrong: %+v", fs)
	}
}

// A dead network must fail open: nil index, no panic.
func TestScoresFailsOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if idx := Scores(ctx, &http.Client{}, []string{"CVE-2021-44228"}); idx != nil {
		t.Errorf("a failed query must yield nil, got %d entries", len(idx))
	}
}
