package npm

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
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1", len(pkgs))
	}
	want := extract.Package{Name: "npm", Version: "11.21.3", Ecosystem: "npm", Source: "npm-global"}
	if pkgs[0] != want {
		t.Errorf("got %+v, want %+v", pkgs[0], want)
	}
}

func TestParseInvalid(t *testing.T) {
	if pkgs := Parse([]byte("not json")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
