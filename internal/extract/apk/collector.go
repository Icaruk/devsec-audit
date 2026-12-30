// Package apk collects Alpine packages from the apk database file
// (/lib/apk/db/installed): a plain-text block per package, so no apk
// binary and no exec are needed. Alpine's OSV records are keyed by the
// vbranch — the namespace is "alpine:v<VERSION_ID>", not just "alpine"
// (verified live: purl and ecosystem queries without the branch return
// nothing; with it they answer). Without the branch, nothing is
// collected: un-auditable inventory is not collected.
package apk

import (
	"context"
	"os"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/osdistro"
)

// dbPath is the apk installed database, present on every Alpine system.
var dbPath = "/lib/apk/db/installed"

// New returns the apk collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "apk" }

// branch resolves the Alpine vbranch; a var so tests can pin it without
// touching the machine's /etc/os-release.
var branch = func() (string, bool) { return osdistro.VersionID() }

// Collect parses the installed database. A missing database (not Alpine)
// or a missing os-release version yields no packages, never an error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	b, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, nil
	}
	v, ok := branch()
	if !ok {
		return nil, nil // no vbranch: the purl could not match any record
	}
	pkgs := Parse(b)
	ns := "alpine:v" + v
	for i := range pkgs {
		pkgs[i].Namespace = ns
		pkgs[i].Source = "apk db"
	}
	return pkgs, nil
}
