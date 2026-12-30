package nvm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// testdata/versions.txt is the REAL listing of ~/.nvm/versions/node on the
// reference machine (captured with ls, never typed from memory).
func TestParseRealListing(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "versions.txt"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 7 {
		t.Fatalf("parsed %d packages, want 7", len(pkgs))
	}
	want := map[string]string{
		"20.19.5": "nvm", "22.15.0": "nvm", "22.23.4": "nvm",
		"24.15.0": "nvm", "24.22.1": "nvm", "24.22.3": "nvm", "26.13.0": "nvm",
	}
	for _, p := range pkgs {
		if want[p.Version] == "" || p.Name != "node" || p.Ecosystem != "nvm" {
			t.Errorf("unexpected package %+v", p)
		}
		delete(want, p.Version)
	}
	if len(want) > 0 {
		t.Errorf("missing versions: %v", want)
	}
}

func TestParseJunk(t *testing.T) {
	pkgs := Parse([]byte("v26.13.0\ninstallation\ndefault\nv20\naliases\n"))
	if len(pkgs) != 1 || pkgs[0].Version != "26.13.0" {
		t.Errorf("junk lines not filtered: %+v", pkgs)
	}
}

// Collect exercises the real directory path against a relocated NVM_DIR;
// the machine's own ~/.nvm must not leak into the test.
func TestCollectRelocatedRoot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	dir := filepath.Join(home, "nvm", "versions", "node")
	for _, v := range []string{"v26.13.0", "v24.22.1"} {
		if err := os.MkdirAll(filepath.Join(dir, v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("NVM_DIR", filepath.Join(home, "nvm"))
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("collected %d packages, want 2", len(pkgs))
	}
}
