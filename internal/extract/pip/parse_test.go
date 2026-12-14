package pip

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/list.json")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 18 {
		t.Fatalf("got %d packages, want 18", len(pkgs))
	}
	if pkgs[4].Name != "Django" || pkgs[4].Version != "2.2" || pkgs[4].Ecosystem != "pip" {
		t.Errorf("got %+v", pkgs[4])
	}
}

func TestParseInvalid(t *testing.T) {
	if pkgs := Parse([]byte("nope")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
