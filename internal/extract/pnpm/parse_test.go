package pnpm

import (
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/ls.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParse(t *testing.T) {
	pkgs := Parse(fixture(t))
	if len(pkgs) != 3 {
		t.Fatalf("got %d packages, want 3", len(pkgs))
	}
	want := extract.Package{Name: "@opencode/cli", Version: "2.1.4", Ecosystem: "pnpm", Source: "pnpm-global"}
	found := false
	for _, p := range pkgs {
		found = found || p == want
	}
	if !found {
		t.Errorf("missing %+v in %+v", want, pkgs)
	}
}

func TestParseInvalid(t *testing.T) {
	if pkgs := Parse([]byte("not json")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
