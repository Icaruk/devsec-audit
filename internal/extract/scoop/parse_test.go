package scoop

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/export.json")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "doppler" || pkgs[0].Version != "3.66.5" || pkgs[0].Ecosystem != "scoop" {
		t.Errorf("got %+v", pkgs[0])
	}
}
