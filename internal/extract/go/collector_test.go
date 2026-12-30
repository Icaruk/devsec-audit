package golang

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCollectIncludesToolchain is the regression for the errgroup bug: the
// stdlib package was collected AFTER g.Wait(), with the errgroup's already
// canceled context, so `go env GOVERSION` always failed and the Go toolchain
// never reached the SBOM - invisible to both OSV stdlib advisories and the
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

// A Go binary sitting on PATH is read with debug/buildinfo (no exec): the
// test executable itself is copied into an isolated PATH root.
func TestCollectReadsPathBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copied := filepath.Join(dir, "fixture-go-binary.exe") // .exe passes the windows filter; harmless on unix
	if err := os.WriteFile(copied, b, 0o755); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("GOBIN", filepath.Join(home, "nobin"))
	t.Setenv("GOPATH", filepath.Join(home, "nogopath"))
	t.Setenv("PATH", dir)

	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range pkgs {
		if p.Source == copied && p.Ecosystem == "go" && p.Version != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no modules read from PATH binary %s: %+v", copied, pkgs)
	}
}
