package fnm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Directory shape from fnm's documented tree: node-versions/v20.10.0 with
// an installation/ subdir inside.
func TestParse(t *testing.T) {
	pkgs := Parse([]byte("v20.10.0\nv18.19.0\ninstallation\nv20.10.0_x64\n"))
	if len(pkgs) != 3 {
		t.Fatalf("parsed %d, want 3", len(pkgs))
	}
	if pkgs[0].Version != "20.10.0" || pkgs[0].Name != "node" || pkgs[0].Ecosystem != "fnm" {
		t.Errorf("unexpected package %+v", pkgs[0])
	}
	if pkgs[2].Version != "20.10.0" {
		t.Errorf("_suffix not tolerated: %+v", pkgs[2])
	}
}

func TestCollectRelocatedRoot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	fnmDir := filepath.Join(home, "fnm")
	for _, v := range []string{"v20.10.0", "v22.12.0"} {
		if err := os.MkdirAll(filepath.Join(fnmDir, "node-versions", v, "installation"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FNM_DIR", fnmDir)
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("collected %d, want 2", len(pkgs))
	}
}
