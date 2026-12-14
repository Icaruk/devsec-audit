//go:build windows && hosttest

// Host test: runs the real `winget list` on the machine and checks that the
// collector, not just the parser, produces packages. Read-only.
//
// A Windows CONTAINER cannot cover this: winget does not run on Server Core
// at all (MSIX client, unsupported there), and Kiri only runs Linux
// containers anyway. This is the closest honest coverage.
//
//	go test -tags hosttest ./internal/extract/winget -v
package winget

import (
	"context"
	"testing"
)

func TestCollectHost(t *testing.T) {
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) < 10 {
		t.Fatalf("got %d packages from the real winget, want at least 10", len(pkgs))
	}
	withVersion := 0
	for _, p := range pkgs {
		if p.Version != "" {
			withVersion++
		}
		if p.Name == "" || p.Ecosystem != "winget" {
			t.Errorf("bad package %+v", p)
		}
	}
	// "Unknown" is a real version in `winget list`; most rows carry one.
	if withVersion*10 < len(pkgs)*8 {
		t.Errorf("only %d of %d packages have a version", withVersion, len(pkgs))
	}
	t.Logf("%d packages from winget, %d with version", len(pkgs), withVersion)
}
