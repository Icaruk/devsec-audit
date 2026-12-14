package bun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

func TestParseManifest(t *testing.T) {
	b, err := os.ReadFile("testdata/package.json")
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := ParseManifest(b); !ok || v != "1.0.0" {
		t.Errorf("got %q, %v; want 1.0.0", v, ok)
	}
}

func TestParseDir(t *testing.T) {
	pkgs := ParseDir(filepath.Join("testdata", "node_modules"))
	want := []extract.Package{
		{Name: "@scope/thing", Version: "2.0.0", Ecosystem: "bun", Source: "bun-global"},
		{Name: "lodash", Version: "4.17.20", Ecosystem: "bun", Source: "bun-global"},
	}
	if len(pkgs) != len(want) {
		t.Fatalf("got %d packages, want %d: %+v", len(pkgs), len(want), pkgs)
	}
	for i := range want {
		if pkgs[i] != want[i] {
			t.Errorf("got %+v, want %+v", pkgs[i], want[i])
		}
	}
}

func TestParseDirMissing(t *testing.T) {
	if pkgs := ParseDir(filepath.Join("testdata", "nope")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
