package mise

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/ls.json")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) == 0 {
		t.Fatal("got no packages")
	}
	for i := 1; i < len(pkgs); i++ {
		if pkgs[i-1].Name > pkgs[i].Name {
			t.Errorf("not sorted: %q before %q", pkgs[i-1].Name, pkgs[i].Name)
		}
	}
	for _, p := range pkgs {
		if p.Ecosystem != "mise" || p.Version == "" {
			t.Errorf("bad package %+v", p)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	if pkgs := Parse([]byte("nope")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
