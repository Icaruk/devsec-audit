package composer

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/show.json")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 1 || pkgs[0].Name != "psr/log" || pkgs[0].Version != "1.1.4" {
		t.Fatalf("got %+v", pkgs)
	}
}

// Composer 1 printed a bare array.
func TestParseBareArray(t *testing.T) {
	pkgs := Parse([]byte(`[{"name":"psr/log","version":"1.1.4"}]`))
	if len(pkgs) != 1 || pkgs[0].Version != "1.1.4" {
		t.Errorf("got %+v", pkgs)
	}
}

func TestParseInvalid(t *testing.T) {
	if pkgs := Parse([]byte("nope")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
