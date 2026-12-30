package volta

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Real directory names from documented volta installs (ls of
// ~/.volta/tools/image/node on real machines): no v-prefix.
func TestParseNoVPrefix(t *testing.T) {
	pkgs := Parse([]byte("18.19.1\n18.20.5\n22.12.0\n24.22.0\n"))
	if len(pkgs) != 4 {
		t.Fatalf("parsed %d, want 4", len(pkgs))
	}
	if pkgs[0].Version != "18.19.1" || pkgs[0].Name != "node" || pkgs[0].Ecosystem != "volta" {
		t.Errorf("unexpected package %+v", pkgs[0])
	}
}

func TestCollectRelocatedRoot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	volta := filepath.Join(home, "volta")
	for _, v := range []string{"22.12.0", "24.22.0"} {
		if err := os.MkdirAll(filepath.Join(volta, "tools", "image", "node", v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("VOLTA_HOME", volta)
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("collected %d, want 2", len(pkgs))
	}
}
