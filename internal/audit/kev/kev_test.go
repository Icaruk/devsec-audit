package kev

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// testdata/catalog.json: the real CISA feed, trimmed to two entries
// (CVE-2021-44228 log4shell, CVE-2023-4863 libwebp), structure intact.
func TestParseRealCatalog(t *testing.T) {
	b, err := os.ReadFile("testdata/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	idx, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := idx["CVE-2021-44228"]
	if !ok || e.CVE != "CVE-2021-44228" {
		t.Errorf("log4shell expected in the index, got %+v", e)
	}
	if len(idx) != 2 {
		t.Errorf("got %d entries, want 2", len(idx))
	}
}

// Enrichment flags by id or alias, case-insensitive, and leaves the rest.
func TestEnrich(t *testing.T) {
	idx := map[string]Entry{"CVE-2021-44228": {CVE: "CVE-2021-44228"}}
	fs := []report.Finding{
		{ID: "CVE-2021-44228"},
		{ID: "GHSA-xxx", Aliases: []string{"CVE-2021-44228"}},
		{ID: "cve-2021-44228"},
		{ID: "GHSA-unrelated"},
	}
	if n := Enrich(fs, idx); n != 3 {
		t.Fatalf("got %d flagged, want 3", n)
	}
	for i, want := range []bool{true, true, true, false} {
		if fs[i].KnownExploited != want {
			t.Errorf("finding %d: known_exploited = %v, want %v", i, fs[i].KnownExploited, want)
		}
	}
	Enrich(fs, nil)
	if fs[0].KnownExploited != true {
		t.Error("an empty index must not clear an already-set flag")
	}
}

// Index on a dead network returns nil (skip, never fail).
func TestIndexFailsOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if idx := Index(ctx, &http.Client{}); idx != nil {
		t.Errorf("a failed fetch must yield nil, got %d entries", len(idx))
	}
}
