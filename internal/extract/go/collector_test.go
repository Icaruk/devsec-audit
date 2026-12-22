package golang

import (
	"context"
	"strings"
	"testing"
)

// TestCollectIncludesToolchain is the regression for the errgroup bug: the
// stdlib package was collected AFTER g.Wait(), with the errgroup's already
// canceled context, so `go env GOVERSION` always failed and the Go toolchain
// never reached the SBOM — invisible to both OSV stdlib advisories and the
// EOL source. Requires the go binary, which any test run has by definition.
func TestCollectIncludesToolchain(t *testing.T) {
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range pkgs {
		if p.Ecosystem == "go" && p.Name == "stdlib" {
			found = true
			if p.Version == "" {
				t.Error("stdlib collected without a version")
			}
			if !strings.HasPrefix(p.Version, "1.") {
				t.Errorf("stdlib version %q does not look like a Go release", p.Version)
			}
		}
	}
	if !found {
		t.Fatal("go toolchain (stdlib) not collected: errgroup context cancellation bug")
	}
}
