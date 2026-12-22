package asdf

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	pkgs := Parse([]byte("nodejs/20.11.1\npython/3.12.4\nruby/3.3.5\nnodejs/lts-hydrogen\nnodejs/v18.20.4\njunk\n"))
	if len(pkgs) != 4 {
		t.Fatalf("parsed %d packages, want 4", len(pkgs))
	}
	if pkgs[0].Name != "nodejs" || pkgs[0].Version != "20.11.1" || pkgs[0].Ecosystem != "asdf" {
		t.Errorf("unexpected first package %+v", pkgs[0])
	}
	if pkgs[3].Version != "18.20.4" {
		t.Errorf("v-prefix not stripped: %+v", pkgs[3])
	}
}

func TestCollectRelocatedRoot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	base := filepath.Join(home, "asdf")
	for _, pv := range []string{"nodejs/20.11.1", "nodejs/22.12.0", "python/3.12.4"} {
		if err := os.MkdirAll(filepath.Join(base, "installs", pv), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ASDF_DATA_DIR", base)
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 3 {
		t.Fatalf("collected %d packages, want 3", len(pkgs))
	}
}
