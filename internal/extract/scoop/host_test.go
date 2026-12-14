//go:build windows && hosttest

// Host test: runs the real `scoop export` on the machine and checks that the
// collector produces packages. Read-only.
//
// Scoop does work in a Windows servercore container, but Kiri only runs Linux
// containers, so that image cannot be built here. This test covers the same
// gap (the collector end to end) on the host.
//
//	go test -tags hosttest ./internal/extract/scoop -v
package scoop

import (
	"context"
	"testing"
)

func TestCollectHost(t *testing.T) {
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Scoop may be installed with nothing in it; the point is that the
	// command runs and its output parses. Skip instead of failing then.
	if len(pkgs) == 0 {
		t.Skip("scoop installed but no apps: nothing to parse")
	}
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" || p.Ecosystem != "scoop" {
			t.Errorf("bad package %+v", p)
		}
	}
	t.Logf("%d packages from scoop", len(pkgs))
}
