package sdkman

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	pkgs := Parse([]byte("java/17.0.9-tem\ngradle/8.5\nmaven/3.9.6\njava/current\njunk\n"))
	if len(pkgs) != 3 {
		t.Fatalf("parsed %d, want 3: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "java" || pkgs[0].Version != "17.0.9-tem" || pkgs[0].Ecosystem != "sdkman" {
		t.Errorf("java wrong: %+v", pkgs[0])
	}
	if pkgs[2].Name != "maven" || pkgs[2].Version != "3.9.6" {
		t.Errorf("maven wrong: %+v", pkgs[2])
	}
}

func TestCollect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	base := filepath.Join(home, ".sdkman", "candidates")
	for _, cv := range []string{"java/17.0.9-tem", "java/21.0.1-tem", "gradle/8.5"} {
		if err := os.MkdirAll(filepath.Join(base, cv), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 3 {
		t.Fatalf("collected %d, want 3: %+v", len(pkgs), pkgs)
	}
}
