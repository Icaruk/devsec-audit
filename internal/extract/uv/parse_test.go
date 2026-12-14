package uv

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	// The two "- binary" lines under the tool must not become packages.
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1: %+v", len(pkgs), pkgs)
	}
	p := pkgs[0]
	if p.Name != "cocoindex-code" || p.Version != "0.2.3" || p.Ecosystem != "uv" {
		t.Errorf("got %+v", p)
	}
}
