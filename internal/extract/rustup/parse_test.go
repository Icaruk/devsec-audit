package rustup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	pkgs := Parse([]byte("1.75.0-x86_64-apple-darwin\n1.83-aarch64-unknown-linux-gnu\nstable-x86_64-apple-darwin\nnightly-2024-01-01-x86_64\n"))
	if len(pkgs) != 2 {
		t.Fatalf("parsed %d, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "rust" || pkgs[0].Version != "1.75.0" || pkgs[0].Ecosystem != "rustup" {
		t.Errorf("toolchain wrong: %+v", pkgs[0])
	}
	if pkgs[1].Version != "1.83" {
		t.Errorf("two-segment version wrong: %+v", pkgs[1])
	}
}

func TestCollect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	dir := filepath.Join(home, "rustup", "toolchains")
	for _, tc := range []string{"1.75.0-x86_64-apple-darwin", "stable-x86_64-apple-darwin"} {
		if err := os.MkdirAll(filepath.Join(dir, tc), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("RUSTUP_HOME", filepath.Join(home, "rustup"))
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Version != "1.75.0" {
		t.Fatalf("collected %+v, want only the versioned toolchain", pkgs)
	}
}
