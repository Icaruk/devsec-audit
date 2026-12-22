// Package golang collects the Go modules linked into the binaries in GOBIN
// (or GOPATH/bin), using `go version -m <binary>`: the tool's own module and
// every dependency module embedded in it. The directory is "go" but a
// package cannot be named after the keyword.
package golang

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"golang.org/x/sync/errgroup"
)

// New returns the go collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "go" }

// binConcurrency bounds how many `go version -m` run at once: one per binary
// in the dir, and a normal dev machine has dozens.
const binConcurrency = 4

// Collect runs `go version -m` on every file in the Go bin dir, a few at a
// time. Identical module@version pairs across binaries collapse in normalize.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	// The toolchain itself, captured BEFORE the errgroup: WithContext
	// cancels its derived context on Wait, and the GOVERSION call used to
	// run after it — the stdlib component silently never made it to the
	// SBOM (regression: TestCollectIncludesToolchain). OSV's Go vulndb
	// files stdlib advisories under the pseudo-package "stdlib"
	// (verified live: ~90 entries for 1.21).
	var pkgs []extract.Package
	if v, ok := extract.Run(ctx, "go", "env", "GOVERSION"); ok {
		if ver := strings.TrimPrefix(strings.TrimSpace(string(v)), "go"); ver != "" {
			pkgs = append(pkgs, extract.Package{Name: "stdlib", Version: ver, Ecosystem: "go", Source: "go toolchain"})
		}
	}

	bin, ok := extract.Run(ctx, "go", "env", "GOBIN")
	if !ok {
		return pkgs, nil
	}
	dir := strings.TrimSpace(string(bin))
	if dir == "" {
		if p, ok := extract.Run(ctx, "go", "env", "GOPATH"); ok {
			dir = filepath.Join(strings.TrimSpace(string(p)), "bin")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return pkgs, nil
	}

	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(binConcurrency)
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), "~") {
			continue
		}
		e := e
		g.Go(func() error {
			out, ok := extract.Run(gctx, "go", "version", "-m", filepath.Join(dir, e.Name()))
			if !ok {
				return nil // not a Go binary, or unreadable: skip it
			}
			// Full path, not just the name: this is what the UI shows as
			// "where to act", so it must be findable on disk.
			found := Parse(out, filepath.Join(dir, e.Name()))
			mu.Lock()
			pkgs = append(pkgs, found...)
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return pkgs, nil
}
